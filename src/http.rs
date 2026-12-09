//! HTTP access: the [`Fetcher`] trait a [`Db`](crate::Db) downloads
//! through, its default implementation over `rsurl` (pure-Rust HTTP/1.1,
//! HTTP/2 and TLS), and the checks applied to every answer.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::error::{Error, Result};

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

/// The network side of a database: its fetcher and the offline switch.
pub(crate) struct Net {
    fetcher: Arc<dyn Fetcher>,
    offline: AtomicBool,
}

impl Net {
    pub(crate) fn new(fetcher: Option<Arc<dyn Fetcher>>, offline: bool) -> Net {
        Net {
            fetcher: fetcher.unwrap_or_else(|| Arc::new(RsurlFetcher)),
            offline: AtomicBool::new(offline),
        }
    }

    pub(crate) fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::Relaxed);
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
        self.fetcher.get(url, range)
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
