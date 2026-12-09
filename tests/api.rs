//! Compile-time checks of the auto traits and derives the public API
//! promises: losing one is a breaking change, so it must fail the build.

use apkg::{
    Arch, ArchOs, Attr, CacheCleanup, Config, Db, DirEntry, Error, Fetcher, FileKind, JsonValue,
    LogHandler, Lookup, Os, Package, Response, SubDb,
};

const fn send_sync<T: Send + Sync>() {}
const fn copy<T: Copy>() {}
const fn clone<T: Clone>() {}
const fn eq_hash_ord<T: Eq + std::hash::Hash + Ord>() {}
const fn eq<T: Eq>() {}
const fn default<T: Default>() {}
const fn error<T: std::error::Error + Send + Sync + 'static>() {}

const _: () = {
    send_sync::<Db>();
    send_sync::<SubDb>();
    send_sync::<Package>();
    send_sync::<Config>();
    send_sync::<Lookup>();
    send_sync::<Attr>();
    send_sync::<DirEntry>();
    send_sync::<CacheCleanup>();
    send_sync::<JsonValue>();
    error::<Error>();
    send_sync::<Response>();
    // a fetcher is shared across threads, behind a trait object
    send_sync::<Box<dyn Fetcher>>();
    send_sync::<LogHandler>();

    clone::<Db>();
    clone::<Config>();
    clone::<Lookup>();
    clone::<JsonValue>();

    copy::<Arch>();
    copy::<Os>();
    copy::<ArchOs>();
    copy::<FileKind>();
    eq_hash_ord::<Arch>();
    eq_hash_ord::<Os>();
    eq_hash_ord::<ArchOs>();
    eq::<FileKind>();
    eq::<Attr>();
    eq::<DirEntry>();
    eq::<CacheCleanup>();
    eq::<Response>();
    clone::<Response>();
    default::<CacheCleanup>();
};

#[cfg(feature = "fuse")]
const _: () = {
    use apkg::fuse::{Handoff, Mount, MountOptions, Server};
    send_sync::<Server>();
    send_sync::<Mount>();
    send_sync::<Handoff>();
    send_sync::<MountOptions>();
    default::<MountOptions>();
};
