//! Error type shared by every module of the crate.

use std::fmt;
use std::io;

/// Errors returned by apkg.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Local I/O failure.
    Io(io::Error),
    /// The requested package, file or database does not exist.
    NotFound,
    /// The operation is not valid for this object (e.g. reading a directory).
    Invalid(String),
    /// A signature, hash or format check failed. Data is never served when
    /// this is returned.
    Integrity(String),
    /// A malformed file or response was received.
    Format(String),
    /// The repository could not be reached: name resolution, connection,
    /// TLS or timeout failure, a connection closed mid-response, or offline
    /// mode. Retrying later may succeed.
    #[non_exhaustive]
    Unreachable {
        /// The URL being fetched.
        url: String,
        /// What failed; its [`io::ErrorKind`] tells timeouts, refused
        /// connections and offline mode (`NotConnected`) apart.
        source: io::Error,
    },
    /// The repository answered with an unexpected HTTP status.
    #[non_exhaustive]
    Status {
        /// The URL being fetched.
        url: String,
        /// The HTTP status code.
        status: u16,
    },
    /// Any other HTTP failure (a malformed or short response).
    Http(String),
    /// Error from the squashfs layer.
    Squashfs(String),
    /// The operation is not supported on this platform/build.
    Unsupported(String),
}

/// Shorthand result type.
pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "i/o error: {e}"),
            Error::NotFound => f.write_str("not found"),
            Error::Invalid(s) => write!(f, "invalid: {s}"),
            Error::Integrity(s) => write!(f, "integrity check failed: {s}"),
            Error::Format(s) => write!(f, "bad format: {s}"),
            Error::Unreachable { url, source } => write!(f, "cannot reach {url}: {source}"),
            Error::Status { url, status } => write!(f, "{url}: HTTP status {status}"),
            Error::Http(s) => write!(f, "http: {s}"),
            Error::Squashfs(s) => write!(f, "squashfs: {s}"),
            Error::Unsupported(s) => write!(f, "unsupported: {s}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) | Error::Unreachable { source: e, .. } => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        // Our own errors cross the squashfs layer wrapped in an io::Error
        // (package reads go through fstool's block device): unwrap them, so
        // an integrity failure stays one.
        // fstool's file reader wraps its own error around it once more.
        if e.get_ref()
            .is_some_and(|i| i.is::<Error>() || i.is::<fstool::Error>())
        {
            let inner = e.into_inner().unwrap();
            return match inner.downcast::<Error>() {
                Ok(own) => *own,
                Err(inner) => Error::fs(*inner.downcast::<fstool::Error>().unwrap()),
            };
        }
        // NotFound stays an io error: callers should use `is_not_found`
        Error::Io(e)
    }
}

impl Error {
    /// Conversion from the squashfs layer (kept out of the public API so
    /// fstool is not a public dependency).
    pub(crate) fn fs(e: fstool::Error) -> Self {
        match e {
            fstool::Error::Io(e) => Error::from(e),
            other => Error::Squashfs(other.to_string()),
        }
    }
}

impl Error {
    /// Conversion from the HTTP layer (see [`Error::fs`]): transport
    /// failures become [`Error::Unreachable`], error statuses
    /// [`Error::Status`].
    pub(crate) fn http(url: &str, e: rsurl::Error) -> Self {
        match e {
            rsurl::Error::Io(source) => Error::unreachable(url, source),
            rsurl::Error::UnexpectedEof => Error::unreachable(
                url,
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed before the response was complete",
                ),
            ),
            rsurl::Error::Status { code, .. } => Error::bad_status(url, code),
            other => Error::Http(format!("{url}: {other}")),
        }
    }
}

impl Error {
    /// An [`Error::Unreachable`]: for a custom
    /// [`Fetcher`](crate::Fetcher) to report that no answer came.
    pub fn unreachable(url: impl Into<String>, source: io::Error) -> Error {
        Error::Unreachable {
            url: url.into(),
            source,
        }
    }

    /// An [`Error::Status`]: the server answered `status` for `url`.
    pub fn bad_status(url: impl Into<String>, status: u16) -> Error {
        Error::Status {
            url: url.into(),
            status,
        }
    }

    /// True when the repository could not be reached at all (see
    /// [`Error::Unreachable`]), as opposed to answering with an error.
    pub fn is_unreachable(&self) -> bool {
        matches!(self, Error::Unreachable { .. })
    }

    /// The HTTP status of an [`Error::Status`].
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Error::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// True when the error means "does not exist".
    pub fn is_not_found(&self) -> bool {
        match self {
            Error::NotFound => true,
            Error::Io(e) => e.kind() == io::ErrorKind::NotFound,
            _ => false,
        }
    }

    /// Best-effort mapping to a Linux errno value (positive).
    pub fn errno(&self) -> i32 {
        const ENOENT: i32 = 2;
        const EIO: i32 = 5;
        const EINVAL: i32 = 22;
        const ENOSYS: i32 = 38;
        match self {
            Error::NotFound => ENOENT,
            Error::Io(e) => e
                .raw_os_error()
                .unwrap_or(if e.kind() == io::ErrorKind::NotFound {
                    ENOENT
                } else {
                    EIO
                }),
            Error::Invalid(_) => EINVAL,
            Error::Unsupported(_) => ENOSYS,
            _ => EIO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_errors_are_structured() {
        let e = Error::http(
            "https://x/",
            rsurl::Error::Io(io::ErrorKind::TimedOut.into()),
        );
        assert!(e.is_unreachable());
        assert!(
            matches!(&e, Error::Unreachable { url, source } if url == "https://x/" && source.kind() == io::ErrorKind::TimedOut)
        );
        assert!(Error::http("u", rsurl::Error::UnexpectedEof).is_unreachable());
        let e = Error::http(
            "u",
            rsurl::Error::Status {
                code: 503,
                reason: "x".into(),
            },
        );
        assert_eq!(e.status_code(), Some(503));
        assert!(!e.is_unreachable());
        let e = Error::http("u", rsurl::Error::BadResponse("junk".into()));
        assert!(matches!(e, Error::Http(_)));
        assert_eq!(Error::bad_status("u", 404).status_code(), Some(404));
    }

    #[test]
    fn own_errors_come_back_out_of_io_errors() {
        let wrapped = io::Error::other(Error::Integrity("block 3".into()));
        assert!(matches!(Error::from(wrapped), Error::Integrity(m) if m == "block 3"));
        let through_fstool = fstool::Error::Io(io::Error::other(Error::bad_status("u", 503)));
        assert_eq!(Error::fs(through_fstool).status_code(), Some(503));
        let twice = io::Error::other(fstool::Error::Io(io::Error::other(Error::Integrity(
            "block 4".into(),
        ))));
        assert!(matches!(Error::from(twice), Error::Integrity(m) if m == "block 4"));
        let plain = io::Error::from(io::ErrorKind::NotFound);
        assert!(Error::from(plain).is_not_found());
    }
}
