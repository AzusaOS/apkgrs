//! # apkg — AzusaOS packages
//!
//! Access the signed AzusaOS package repository from Rust: keep a local,
//! signature-verified index of a package database, resolve package names
//! (with version-aware "latest" matching), and read files from packages,
//! which are downloaded on demand block by block, each block checked
//! against the package's signed hash table.
//!
//! ```no_run
//! use apkg::{Config, Db};
//!
//! let db = Db::open(Config::new("main", "/tmp/apkg-cache"))?;
//! let zlib = db.find("sys-libs.zlib.libs")?;
//! println!("{} -> {}", zlib.name(), zlib.repo_path());
//! for e in zlib.read_dir("/")? {
//!     println!("  {} ({:?})", e.name, e.kind);
//! }
//! # Ok::<(), apkg::Error>(())
//! ```
//!
//! With the `fuse` feature, [`fuse`] serves a database as a FUSE filesystem
//! (the `/pkg/main` tree of AzusaOS); the `bin` feature builds the `apkg`
//! daemon. Everything is pure Rust with no C dependency, and builds for the
//! libc-free `x86_64-unknown-linux-fullrust` target.
//!
//! # Integration
//!
//! * Downloads go through a [`Fetcher`]; the default is the crate's own
//!   client, [`Config::with_fetcher`] substitutes yours. Whatever the
//!   transport, every database and block is verified before use.
//! * [`Config::offline`] and [`Db::set_offline`] stop all network access;
//!   [`Db::last_checked`] says how old the local index is.
//! * Network failures are [`Error::Unreachable`] (no answer) or
//!   [`Error::Status`] (an HTTP error status).
//! * Log lines go to stderr, to a handler set with [`set_logger`], or
//!   nowhere with [`set_quiet`].
//!
//! # Stability
//!
//! The public API is what this page documents: the items at the crate root
//! and, with the `fuse` feature, [`fuse`]. It is built to grow without a
//! breaking release:
//!
//! * [`Error`], [`Lookup`], [`Os`] and [`Arch`] are `#[non_exhaustive]`:
//!   new variants may appear, so matches need a `_` arm. [`FileKind`] (the
//!   POSIX file types) and [`JsonValue`] (the JSON value kinds) are closed
//!   sets and stay exhaustive.
//! * [`Config`], [`Attr`], [`DirEntry`], [`CacheCleanup`] and
//!   [`fuse::MountOptions`] are `#[non_exhaustive]`: their fields may be read
//!   and set, but they are built with their constructor or `Default`, so
//!   fields may be added.
//! * The auto traits and derives checked in `tests/api.rs` (`Send + Sync`
//!   everywhere, `Copy` on the small platform types) are promised.
//!
//! No dependency is public: no foreign type appears in the API. Items
//! marked `#[doc(hidden)]` (the `__private` module, the `log!` macro) serve
//! the binaries of this package and may change in any release.

use crate::sync::RwLockExt as _;

mod apdb;
mod base64;
mod cache;
mod collate;
mod db;
mod error;
mod http;
mod json;
mod jwt;
mod ldcache;
mod membudget;
mod osarch;
mod package;
mod pkgfile;
pub mod provides;
mod remote;
mod sig;
mod squash;
mod store;
mod sync;
mod timefmt;

#[cfg(feature = "fuse")]
pub mod fuse;
#[cfg(any(feature = "fuse", feature = "tools"))]
mod sys;

#[cfg(feature = "tools")]
mod convert;
#[cfg(feature = "tools")]
mod index;
#[cfg(feature = "tools")]
mod sign;

pub use cache::CacheCleanup;
pub use db::{Config, DEFAULT_CHANNEL, DEFAULT_PREFIX, Db, LATEST_CHANNEL, Lookup, SubDb};
pub use error::{Error, Result};
pub use http::{Fetcher, Response};
pub use json::Value as JsonValue;
pub use membudget::{DEFAULT_CACHE_BUDGET, cache_budget, cache_used, set_cache_budget};
pub use osarch::{Arch, ArchOs, Os};
pub use package::{Attr, DirEntry, FileKind, Package};
pub use provides::Provided;

/// Internals shared with the binaries, examples and tests of this package.
/// Not part of the public API: anything here may change in any release.
#[doc(hidden)]
pub mod __private {
    pub use crate::apdb::{Database, PackageRecord, Pin};
    use crate::sync::RwLockExt as _;

    pub fn log_line(args: std::fmt::Arguments<'_>) {
        if crate::QUIET.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if let Some(handler) = crate::LOGGER.read_or_recover().as_ref() {
            handler(&args.to_string());
            return;
        }
        use std::io::Write;
        let t = crate::timefmt::now();
        let stamp = crate::timefmt::stamp(t);
        let line = format!(
            "{}/{}/{} {}:{}:{} {}\n",
            &stamp[0..4],
            &stamp[4..6],
            &stamp[6..8],
            &stamp[8..10],
            &stamp[10..12],
            &stamp[12..14],
            args
        );
        let _ = std::io::stderr().lock().write_all(line.as_bytes());
    }

    pub mod sig {
        pub use crate::sig::*;
    }
    #[cfg(any(feature = "fuse", feature = "tools"))]
    pub mod sys {
        pub use crate::sys::*;
    }
    #[cfg(feature = "tools")]
    pub mod convert {
        pub use crate::convert::*;
    }
    #[cfg(feature = "tools")]
    pub mod index {
        pub use crate::index::*;
    }
    #[cfg(feature = "tools")]
    pub mod sign {
        pub use crate::sign::*;
    }
}

/// Crate version.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build date tag (`YYYYMMDDhhmmss`, UTC) of this build: the daemon's
/// self-updater compares it with `azusa.apkg.core`'s. `unknown` when the
/// build had none (see `build.rs`).
pub const BUILD_DATE: &str = env!("APKG_DATE_TAG");

static QUIET: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A log handler (see [`set_logger`]).
pub type LogHandler = Box<dyn Fn(&str) + Send + Sync>;

static LOGGER: std::sync::RwLock<Option<LogHandler>> = std::sync::RwLock::new(None);

/// Silence (or re-enable) the crate's log output.
pub fn set_quiet(q: bool) {
    QUIET.store(q, std::sync::atomic::Ordering::Relaxed);
}

/// Send the crate's log lines to `handler` instead of stderr, or back to
/// stderr with `None`. Lines come without a timestamp or trailing newline,
/// each prefixed by the component that logged it (`apkgdb:`, `apkgfs:`).
/// [`set_quiet`] still silences everything. The handler may be called from
/// any thread, and must not log through this crate itself.
pub fn set_logger(handler: Option<LogHandler>) {
    *LOGGER.write_or_recover() = handler;
}

/// Log a line to stderr, Go `log.Printf` style. Internal.
#[doc(hidden)]
#[macro_export]
macro_rules! log {
    ($($t:tt)*) => { $crate::__private::log_line(format_args!($($t)*)) };
}
