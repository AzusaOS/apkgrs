//! HTTP access: the [`Fetcher`] trait a [`Db`](crate::Db) downloads
//! through, its default implementation over `rsurl` (pure-Rust HTTP/1.1,
//! HTTP/2 and TLS), and the checks applied to every answer.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::sync::LockExt as _;

/// After the repository could not be reached, how long downloads fail at
/// once instead of each waiting for its own connection to time out.
const DOWN_RETRY: Duration = Duration::from_secs(30);

/// Performs the HTTP GET requests of a [`Db`](crate::Db): database
/// updates and package blocks. Set one with
/// [`Config::with_fetcher`](crate::Config::with_fetcher) to go through
/// your own HTTP stack (proxy, authentication, metering, tests); the
/// default uses the crate's own client.
///
/// Nothing a fetcher returns is trusted: databases and package blocks are
/// verified against their signatures before use, whatever the transport.
pub trait Fetcher: Send + Sync {
    /// GET `url`, following redirects, and return the status and the body
    /// as sent (no content decoding: byte ranges must map onto the file).
    ///
    /// With `range: Some((offset, len))`, only those bytes are wanted
    /// (`Range: bytes=offset-(offset+len-1)`); answering `206` with them,
    /// or `200` with the whole file, are both fine.
    ///
    /// Return `Ok` for any HTTP answer, error statuses included: they are
    /// checked by the caller. Errors are for when no answer came; report
    /// them with [`Error::unreachable`] so callers can tell them apart.
    fn get(&self, url: &str, range: Option<(u64, u64)>) -> Result<Response>;
}

/// An HTTP answer, as returned by a [`Fetcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Response {
    /// HTTP status code.
    pub status: u16,
    /// Body, as sent.
    pub body: Vec<u8>,
}

impl Response {
    /// A response with `status` and `body`.
    pub fn new(status: u16, body: Vec<u8>) -> Response {
        Response { status, body }
    }
}

/// The default [`Fetcher`], over `rsurl`.
struct RsurlFetcher;

fn request(url: &str) -> Result<rsurl::Request> {
    Ok(rsurl::Request::get(url)
        .map_err(|e| Error::http(url, e))?
        .header("User-Agent", concat!("apkg/", env!("CARGO_PKG_VERSION")))
        // We verify every byte ourselves; keep the wire format raw so byte
        // ranges map 1:1 onto the file.
        .decompress(false)
        .header("Accept-Encoding", "identity")
        .follow_redirects(true)
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Some(Duration::from_secs(120))))
}

impl Fetcher for RsurlFetcher {
    fn get(&self, url: &str, range: Option<(u64, u64)>) -> Result<Response> {
        let mut req = request(url)?;
        if let Some((offset, len)) = range {
            req = req.header("Range", &format!("bytes={}-{}", offset, offset + len - 1));
        }
        let r = req.send().map_err(|e| Error::http(url, e))?;
        Ok(Response::new(r.status, r.body))
    }
}

/// The network side of a database: its fetcher, the offline switch and
/// the unreachable state.
pub(crate) struct Net {
    fetcher: Arc<dyn Fetcher>,
    offline: AtomicBool,
    down: Mutex<Option<Down>>,
    retry: Duration,
}

/// The repository could not be reached: until `until`, requests fail at
/// once with an error of kind `kind`. Then the next request tries again.
struct Down {
    until: Instant,
    kind: io::ErrorKind,
    cause: String,
}

impl Net {
    pub(crate) fn new(fetcher: Option<Arc<dyn Fetcher>>, offline: bool) -> Net {
        Net {
            fetcher: fetcher.unwrap_or_else(|| Arc::new(RsurlFetcher)),
            offline: AtomicBool::new(offline),
            down: Mutex::new(None),
            retry: DOWN_RETRY,
        }
    }

    pub(crate) fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Relaxed);
    }

    /// Whether the repository is currently known unreachable (a download
    /// failed so in the last moments: downloads fail at once until it is
    /// tried again).
    pub(crate) fn is_down(&self) -> bool {
        self.down
            .lock_or_recover()
            .as_ref()
            .is_some_and(|d| Instant::now() < d.until)
    }

    pub(crate) fn is_offline(&self) -> bool {
        self.offline.load(Ordering::Relaxed)
    }

    fn fetch(&self, url: &str, range: Option<(u64, u64)>) -> Result<Response> {
        if self.is_offline() {
            return Err(Error::unreachable(
                url,
                io::Error::new(io::ErrorKind::NotConnected, "offline mode"),
            ));
        }
        let now = Instant::now();
        if let Some(d) = self.down.lock_or_recover().as_ref()
            && now < d.until
        {
            let wait = (d.until - now).as_secs() + 1;
            return Err(Error::unreachable(
                url,
                io::Error::new(
                    d.kind,
                    format!(
                        "{} (repository unreachable, next attempt in {wait} s)",
                        d.cause
                    ),
                ),
            ));
        }
        let r = self.fetcher.get(url, range);
        let mut down = self.down.lock_or_recover();
        match &r {
            Err(Error::Unreachable { source, .. }) => {
                if down.is_none() {
                    crate::log!(
                        "apkgdb: repository unreachable ({source}), downloads fail at once for {} s",
                        self.retry.as_secs()
                    );
                }
                *down = Some(Down {
                    until: Instant::now() + self.retry,
                    kind: source.kind(),
                    cause: source.to_string(),
                });
            }
            // any answer, error statuses included: it is reachable
            Ok(_) => {
                if down.take().is_some() {
                    crate::log!("apkgdb: repository reachable again");
                }
            }
            Err(_) => {}
        }
        r
    }

    /// GET a URL; returns the status code and body.
    pub(crate) fn get(&self, url: &str) -> Result<(u16, Vec<u8>)> {
        let r = self.fetch(url, None)?;
        Ok((r.status, r.body))
    }

    /// GET a URL and require `200 OK`.
    pub(crate) fn get_ok(&self, url: &str) -> Result<Vec<u8>> {
        let (status, body) = self.get(url)?;
        if status != 200 {
            return Err(Error::bad_status(url, status));
        }
        Ok(body)
    }

    /// Fetch `len` bytes at `offset` with a `Range` request.
    pub(crate) fn get_range(&self, url: &str, offset: u64, len: u64) -> Result<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let r = self.fetch(url, Some((offset, len)))?;
        let body = match r.status {
            206 => r.body,
            // server ignored the range: slice the full body
            200 => {
                let start =
                    usize::try_from(offset).map_err(|_| Error::Http("range too large".into()))?;
                r.body.get(start..).map(|b| b.to_vec()).unwrap_or_default()
            }
            s => return Err(Error::bad_status(url, s)),
        };
        if (body.len() as u64) < len {
            return Err(Error::Http(format!(
                "GET {url}: short range response ({} < {len})",
                body.len()
            )));
        }
        let mut body = body;
        body.truncate(len as usize);
        Ok(body)
    }
}

/// GET a URL directly through `rsurl` (local services, not the repository).
#[cfg(feature = "tools")]
pub(crate) fn get(url: &str) -> Result<(u16, Vec<u8>)> {
    let r = RsurlFetcher.get(url, None)?;
    Ok((r.status, r.body))
}

/// POST `body` directly through `rsurl`; returns the status code and body.
#[cfg(feature = "tools")]
pub(crate) fn post(url: &str, content_type: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
    let r = request(url)?
        .method("POST")
        .header("Content-Type", content_type)
        .body(body)
        .send()
        .map_err(|e| Error::http(url, e))?;
    Ok((r.status, r.body))
}

/// Percent-encode the characters of a repository path that S3 mangles.
pub(crate) fn escape_path(p: &str) -> String {
    p.replace('+', "%2B")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// Down while `down` is set; counts the requests that reach it.
    #[derive(Default)]
    struct Flaky {
        down: AtomicBool,
        calls: AtomicUsize,
    }

    impl Fetcher for Flaky {
        fn get(&self, url: &str, _range: Option<(u64, u64)>) -> Result<Response> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.down.load(Ordering::SeqCst) {
                return Err(Error::unreachable(
                    url,
                    io::Error::from(io::ErrorKind::TimedOut),
                ));
            }
            Ok(Response::new(200, b"ok".to_vec()))
        }
    }

    fn net(f: &Arc<Flaky>, retry: Duration) -> Net {
        let mut n = Net::new(Some(f.clone()), false);
        n.retry = retry;
        n
    }

    #[test]
    fn unreachable_fails_fast_then_retries() {
        let f = Arc::new(Flaky::default());
        let n = net(&f, Duration::from_millis(200));
        f.down.store(true, Ordering::SeqCst);
        let e = n.get("https://x/a").unwrap_err();
        assert!(e.is_unreachable());
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
        // within the window: no request, same kind of error
        for _ in 0..5 {
            match n.get_range("https://x/b", 0, 10).unwrap_err() {
                Error::Unreachable { source, .. } => {
                    assert_eq!(source.kind(), io::ErrorKind::TimedOut);
                    assert!(source.to_string().contains("next attempt in"), "{source}");
                }
                other => panic!("{other}"),
            }
        }
        assert_eq!(f.calls.load(Ordering::SeqCst), 1);
        // after it, the next request tries again, and works
        f.down.store(false, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(n.get_ok("https://x/c").unwrap(), b"ok");
        assert_eq!(f.calls.load(Ordering::SeqCst), 2);
        assert!(n.down.lock_or_recover().is_none());
    }

    #[test]
    fn a_failed_retry_starts_a_new_window() {
        let f = Arc::new(Flaky::default());
        let n = net(&f, Duration::from_millis(100));
        f.down.store(true, Ordering::SeqCst);
        n.get("https://x/a").unwrap_err();
        std::thread::sleep(Duration::from_millis(150));
        n.get("https://x/a").unwrap_err();
        assert_eq!(f.calls.load(Ordering::SeqCst), 2);
        n.get("https://x/a").unwrap_err();
        assert_eq!(f.calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn error_statuses_count_as_reachable() {
        struct NotFound(AtomicUsize);
        impl Fetcher for NotFound {
            fn get(&self, _url: &str, _range: Option<(u64, u64)>) -> Result<Response> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Response::new(404, Vec::new()))
            }
        }
        let f = Arc::new(NotFound(AtomicUsize::new(0)));
        let n = Net::new(Some(f.clone()), false);
        for _ in 0..3 {
            assert_eq!(
                n.get_ok("https://x/a").unwrap_err().status_code(),
                Some(404)
            );
        }
        assert_eq!(f.0.load(Ordering::SeqCst), 3);
    }
}
