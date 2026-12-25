//! Package databases.
//!
//! A [`Db`] is one named repository (e.g. `main`) for the host platform,
//! plus lazily created sub-databases for other platforms (reached with a
//! `.os.arch` name suffix). It keeps a local signed index in sync with the
//! repository, resolves package names, and hands out [`Package`]s.
//!
//! Inode numbers are allocated here for the FUSE layer: `1` is the database
//! root, `2` is the merged `ld.so.cache`, and each package that gets looked
//! up receives `inodes + 1` consecutive numbers starting at 1000 (the first
//! one being the "name → full name" symlink).

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant, SystemTime};

use crate::apdb;
use crate::collate::{Key, cmp_collated};
use crate::error::{Error, Result};
use crate::http::{self, Fetcher, Net};
use crate::json::Value;
use crate::jwt;
use crate::ldcache;
use crate::osarch::ArchOs;
use crate::package::Package;
use crate::store::{PinUpdate, Store};
use crate::sync::{AppendVec, LockExt as _, Published, RwLockExt as _};
use crate::timefmt;

/// Default repository URL prefix.
pub const DEFAULT_PREFIX: &str = "https://data.apkg.net/";

/// Inode of the database root directory.
#[cfg_attr(not(feature = "fuse"), allow(dead_code))]
pub(crate) const ROOT_INO: u64 = 1;
/// Inode of the merged `ld.so.cache`.
pub(crate) const LDSO_INO: u64 = 2;
/// First inode handed to packages.
pub(crate) const FIRST_PKG_INO: u64 = 1000;

/// Database configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Config {
    /// Repository URL prefix, ending in `/`.
    pub prefix: String,
    /// Database name (`main`).
    pub name: String,
    /// Local data directory (index files and package cache).
    pub path: PathBuf,
    /// Platform of the primary database.
    pub archos: ArchOs,
    /// Release channel used to resolve partial names (`stable` by
    /// default). Channels carry version pins distributed with the database;
    /// [`LATEST_CHANNEL`] ignores pins and always picks the newest version,
    /// as does any channel without pins.
    pub channel: String,
    /// Start in offline mode: nothing is downloaded, and anything that
    /// needs the network fails with [`Error::Unreachable`] (kind
    /// `NotConnected`). See [`Db::set_offline`].
    pub offline: bool,
    /// Directory of unsigned local squashfs images to serve (**dangerous**:
    /// nothing in them is verified), as the Go daemon's `-load_unsigned`
    /// did with `<data>/unsigned`. An image named
    /// `<full name>.<os>.<arch>.squashfs` is served as that package, and
    /// wins over the repository: looking up its full name or any prefix of
    /// it ending at a `.` resolves to it (the latest version if several
    /// match). Images added, replaced or removed are noticed within a
    /// second. With no local index and the repository unreachable, the
    /// database still opens (empty), so unsigned packages work offline:
    /// what bootstrapping a build sandbox needs.
    pub unsigned: Option<PathBuf>,
    /// Other platforms whose libraries also go into the merged
    /// `ld.so.cache`: on amd64, `linux.386` when the kernel runs 32-bit
    /// binaries, so that they find their libraries (see
    /// [`ArchOs::compat`] and `fuse::can_run`). Their databases are loaded
    /// when the database opens and at each update (failures are logged,
    /// never fatal); their entries never replace the primary platform's.
    pub ldso_extra: Vec<ArchOs>,
    /// Most disk space the package cache may take, in bytes; 0 (the
    /// default): no bound. See [`Db::trim_cache`].
    pub cache_max: u64,
    /// Least free space to keep on the cache's filesystem, in percent of
    /// its size; 0 (the default): none. See [`Db::trim_cache`].
    pub cache_min_free: u8,
    /// Cap on what [`Config::cache_min_free`] asks for, in bytes; 0: none.
    /// The daemon keeps min(10%, 2 GiB) free by default.
    pub cache_min_free_max: u64,
    /// Memory budget for open packages' caches, process-wide (see
    /// [`set_cache_budget`](crate::set_cache_budget)), set when the
    /// database opens; 0 (the default): leave the current one.
    pub cache_budget: u64,
    fetcher: FetcherSlot,
}

/// The configured [`Fetcher`], if any (`Debug` without requiring it of
/// the fetcher).
#[derive(Clone, Default)]
struct FetcherSlot(Option<Arc<dyn Fetcher>>);

impl std::fmt::Debug for FetcherSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "custom"
        } else {
            "default"
        })
    }
}

/// Default release channel.
pub const DEFAULT_CHANNEL: &str = "stable";
/// Channel that ignores every pin.
pub const LATEST_CHANNEL: &str = "latest";

impl Config {
    /// Configuration for database `name` stored under `path`, for the host
    /// platform, using the default repository.
    pub fn new(name: &str, path: impl Into<PathBuf>) -> Config {
        Config {
            prefix: DEFAULT_PREFIX.to_string(),
            name: name.to_string(),
            path: path.into(),
            archos: ArchOs::host(),
            channel: DEFAULT_CHANNEL.to_string(),
            offline: false,
            unsigned: None,
            ldso_extra: Vec::new(),
            cache_max: 0,
            cache_min_free: 0,
            cache_min_free_max: 0,
            cache_budget: 0,
            fetcher: FetcherSlot::default(),
        }
    }

    /// Download through `fetcher` instead of the crate's own HTTP client.
    pub fn with_fetcher(mut self, fetcher: impl Fetcher + 'static) -> Config {
        self.fetcher = FetcherSlot(Some(Arc::new(fetcher)));
        self
    }
}

/// Callback receiving `(inode, offset, data)` when a virtual file changes
/// (used to push the new `ld.so.cache` into the kernel page cache).
pub(crate) type NotifyFn = Box<dyn Fn(u64, u64, &[u8]) + Send + Sync>;

/// Result of resolving a name in the database root.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Lookup {
    /// The merged `ld.so.cache` file.
    LdsoCache,
    /// A package's root directory (exact full name match).
    PackageRoot(Arc<Package>),
    /// A symlink from a partial name to the latest matching package.
    PackageLink(Arc<Package>),
}

/// Something that owns an inode number.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "fuse"), allow(dead_code))]
pub(crate) enum Node {
    Root,
    LdsoCache,
    /// Package symlink (`name → full name`).
    PackageLink(Arc<Package>),
    /// Node inside a package; the `u32` is the package-local inode number.
    InPackage(Arc<Package>, u32),
}

struct Shared {
    cfg: Config,
    /// The primary database (set by `Db::open`), reached without a lock.
    primary: OnceLock<Arc<SubDb>>,
    /// Inode numbers and the packages they belong to.
    inodes: Inodes,
    /// The opened databases (replaced whole when one is added: that is
    /// rare, reads are frequent).
    subs: Published<HashMap<ArchOs, Arc<SubDb>>>,
    /// One lock per platform whose database is being loaded: a platform
    /// is loaded (downloaded) once at a time, others are not held up.
    sub_load: Mutex<HashMap<ArchOs, Arc<Mutex<()>>>>,
    /// Platforms whose database failed to load: until when it is not
    /// tried again, and why (see [`Db::sub`]).
    sub_failed: Mutex<HashMap<ArchOs, (Instant, Error)>>,
    notify: RwLock<Option<NotifyFn>>,
    /// Read by every partial lookup in a database with pins.
    channel: Published<String>,
    net: Arc<Net>,
    /// Unsigned local images, when `Config::unsigned` is set: full name →
    /// image, per platform (replaced whole by a scan that finds changes).
    unsigned: Published<UnsignedMap>,
    /// Files of the unsigned directory that could not be read as squashfs,
    /// by key: not retried (nor logged again) until they change.
    unsigned_bad: Mutex<std::collections::HashSet<[u8; 32]>>,
    /// When the unsigned directory is due for a rescan, in milliseconds
    /// since `epoch`; the thread that moves it forward scans.
    unsigned_due: std::sync::atomic::AtomicU64,
    /// One scan of the unsigned directory at a time: a scan forced by the
    /// watcher must not be overtaken by one that listed the directory
    /// before the change.
    unsigned_scan: Mutex<()>,
    epoch: Instant,
}

/// A platform whose repository has no database is not asked again for
/// this long (lookups of `name.os.arch` and queries would each ask).
const SUB_MISSING_RETRY: Duration = Duration::from_secs(600);
/// A platform whose database could not be fetched for another reason
/// (repository unreachable, server error) is not tried again for this long.
const SUB_FAILED_RETRY: Duration = Duration::from_secs(30);

/// Inode allocation. Each package looked up keeps its inode range for the
/// life of the process (the kernel may hold any of its numbers), but its
/// [`Package`] object is dropped once idle and unused (see
/// [`Db::unload_idle`]) and made again on demand: what stays per package
/// ever looked up is a [`Slot`], bounded by the number of packages in the
/// loaded indexes.
///
/// Every FUSE request resolves its inode here (see [`Db::node`]), and
/// every lookup finds its package's slot: those reads take no shared lock.
/// Slots are only ever added, at a fixed place ([`AppendVec`]); what
/// changes in a slot (the package object) has a lock of its own.
struct Inodes {
    /// Every package given inodes, by slot number (never removed: numbers
    /// stay given).
    slots: AppendVec<Slot>,
    /// (start inode, slot number), by increasing start inode: slots
    /// allocated in order (all of them, but for restored ones out of
    /// order).
    by_ino: AppendVec<(u64, u32)>,
    /// start inode → slot number, of the slots whose start is below one of
    /// `by_ino` when they are added (restored out of order): rare.
    by_ino_extra: RwLock<BTreeMap<u64, u32>>,
    /// Whether `by_ino_extra` has anything (read without its lock).
    has_extra: AtomicBool,
    /// Next free inode (changed with `write` held).
    next: AtomicU64,
    /// Changes (slots added, packages registered): one at a time.
    write: Mutex<InodesWrite>,
}

/// What only changes of [`Inodes`] use.
#[derive(Default)]
struct InodesWrite {
    /// package hash (key of an unsigned image) → slot number
    by_hash: HashMap<[u8; 32], u32, ShaHash>,
}

impl Inodes {
    fn new() -> Inodes {
        Inodes {
            slots: AppendVec::default(),
            by_ino: AppendVec::default(),
            by_ino_extra: RwLock::new(BTreeMap::new()),
            has_extra: AtomicBool::new(false),
            next: AtomicU64::new(FIRST_PKG_INO),
            write: Mutex::new(InodesWrite::default()),
        }
    }

    fn slot(&self, i: u32) -> Option<&Slot> {
        self.slots.get(i as usize)
    }

    /// The slot whose range has `ino`, if any (its count is not checked):
    /// the one with the highest start at or below `ino`.
    fn owner(&self, ino: u64) -> Option<&Slot> {
        // among the slots allocated in order
        let n = self.by_ino.partition_point(|&(start, _)| start <= ino);
        let mut best = n.checked_sub(1).and_then(|i| self.by_ino.get(i)).copied();
        if self.has_extra.load(Ordering::Acquire) {
            let extra = self.by_ino_extra.read_or_recover();
            if let Some((&start, &i)) = extra.range(..=ino).next_back()
                && best.is_none_or(|(s, _)| start >= s)
            {
                // (at the same start, the later slot wins)
                best = Some((start, i));
            }
        }
        self.slot(best?.1)
    }

    /// Add `slot` (with `write` held, as `w`); returns its number.
    fn insert(&self, w: &mut InodesWrite, slot: Slot) -> u32 {
        let (start, hash) = (slot.start, slot.hash);
        let end = start + u64::from(slot.count) + 1;
        let n = self.slots.len();
        let i = u32::try_from(n).expect("fewer than 2^32 slots");
        if self.slots.push(slot) != n {
            unreachable!("slots are added with the write lock held");
        }
        let in_order = match self.by_ino.len() {
            0 => true,
            l => self
                .by_ino
                .get(l - 1)
                .is_some_and(|&(last, _)| start > last),
        };
        if in_order {
            self.by_ino.push((start, i));
        } else {
            self.by_ino_extra.write_or_recover().insert(start, i);
            self.has_extra.store(true, Ordering::Release);
        }
        w.by_hash.insert(hash, i);
        self.next.fetch_max(end, Ordering::Relaxed);
        i
    }

    /// Every slot by start inode (at the same start, the later slot), with
    /// the next free inode, as one consistent snapshot.
    fn by_start(&self) -> (BTreeMap<u64, &Slot>, u64) {
        let _w = self.write.lock_or_recover();
        let mut m: BTreeMap<u64, &Slot> = BTreeMap::new();
        for &(start, i) in self.by_ino.iter() {
            m.extend(self.slot(i).map(|s| (start, s)));
        }
        for (&start, &i) in self.by_ino_extra.read_or_recover().iter() {
            m.extend(self.slot(i).map(|s| (start, s)));
        }
        (m, self.next.load(Ordering::Relaxed))
    }
}

/// Hashes package hashes (sha256 outputs, or keys of unsigned images,
/// themselves sha256) by their first bytes: they are random already.
#[derive(Default, Clone)]
struct ShaHash;

impl std::hash::BuildHasher for ShaHash {
    type Hasher = ShaHasher;
    fn build_hasher(&self) -> ShaHasher {
        ShaHasher(0)
    }
}

struct ShaHasher(u64);

impl std::hash::Hasher for ShaHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for c in bytes.chunks(8) {
            let mut b = [0u8; 8];
            b[..c.len()].copy_from_slice(c);
            self.0 = self.0.rotate_left(17) ^ u64::from_le_bytes(b);
        }
    }
}

/// A package's inode range.
struct Slot {
    /// First inode (the symlink's).
    start: u64,
    hash: [u8; 32],
    archos: ArchOs,
    /// Inodes of the image (the range has one more: the symlink first).
    count: u32,
    /// Its package object, if any (read-locked by every request for one
    /// of its inodes: they don't wait for each other).
    live: RwLock<Live>,
}

impl Slot {
    /// The instance, if there is one.
    fn package(&self) -> Option<Arc<Package>> {
        self.live.read_or_recover().pkg.upgrade()
    }
}

/// The package object of a [`Slot`].
struct Live {
    /// The instance, while anything holds it.
    pkg: Weak<Package>,
    /// Holds the instance until it is idle (see [`Db::unload_idle`]).
    keep: Option<Arc<Package>>,
    /// When the instance was made (seconds since the Unix epoch): a
    /// package looked up but never opened is idle from then.
    since: u64,
}

/// Unsigned images per platform, by full name.
type UnsignedMap = HashMap<ArchOs, BTreeMap<String, Arc<UnsignedImage>>>;

/// One unsigned image (see `Config::unsigned`).
struct UnsignedImage {
    /// This version of the file: path, size and mtime.
    key: [u8; 32],
    pkg: Arc<Package>,
    /// The image's own `/.ld.so.cache` entries, merged into the
    /// database's `ld.so.cache`.
    ldso: Vec<ldcache::Entry>,
    /// The paths it provides (see [`Db::provided`]), in byte order: what
    /// `apkg-convert` would list in its metadata.
    provides: Vec<UnsignedPath>,
}

impl UnsignedImage {
    /// First of the paths `>= key` (`> key` unless `inclusive`).
    fn seek(&self, key: &str, inclusive: bool) -> Option<&UnsignedPath> {
        let i = self.provides.partition_point(|p| {
            if inclusive {
                p.path.as_str() < key
            } else {
                p.path.as_str() <= key
            }
        });
        self.provides.get(i)
    }

    fn find(&self, path: &str) -> Option<&UnsignedPath> {
        self.seek(path, true).filter(|p| p.path == path)
    }
}

/// One path an unsigned image provides.
struct UnsignedPath {
    path: String,
    /// `st_mode`
    mode: u32,
    /// Size in bytes (the target's length for a symlink).
    size: u64,
    /// Symlink target; empty when not a symlink.
    target: String,
}

/// How often the unsigned directory is rescanned, at most.
const UNSIGNED_RESCAN: Duration = Duration::from_secs(1);
/// The watcher rescans once the directory has been quiet this long: an
/// image being written is read once, finished.
#[cfg(feature = "watch")]
const UNSIGNED_SETTLE: Duration = Duration::from_millis(250);
/// ... or once changes have gone on this long (an image written slowly).
#[cfg(feature = "watch")]
const UNSIGNED_SETTLE_MAX: Duration = Duration::from_secs(5);
/// How often the watcher checks that the database is still open.
#[cfg(feature = "watch")]
const UNSIGNED_WATCH_POLL: Duration = Duration::from_secs(1);

/// The database of one platform.
pub struct SubDb {
    archos: ArchOs,
    /// The index: replaced whole by an update (lookups in progress finish
    /// with the one they started with).
    store: Published<Store>,
    /// The merged ld.so.cache, built on first use (most library users never
    /// read it) and dropped when what it is built from changes.
    ldso: RwLock<Option<Arc<Vec<u8>>>>,
    /// Bumped whenever `ldso` is dropped: a build that raced with a change
    /// is not kept.
    ldso_gen: std::sync::atomic::AtomicU64,
    /// One build at a time.
    ldso_build: Mutex<()>,
    update_lock: Mutex<()>,
}

/// A package database, cheap to clone (shared handle).
#[derive(Clone)]
pub struct Db {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Db {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Db").field("cfg", &self.shared.cfg).finish()
    }
}

impl Db {
    /// Open the database, downloading the index first if there is no local
    /// copy yet.
    pub fn open(cfg: Config) -> Result<Db> {
        if cfg.cache_budget > 0 {
            crate::set_cache_budget(cfg.cache_budget);
        }
        std::fs::create_dir_all(&cfg.path)?;
        let channel = Published::new(cfg.channel.clone());
        let net = Arc::new(Net::new(cfg.fetcher.0.clone(), cfg.offline));
        let db = Db {
            shared: Arc::new(Shared {
                channel,
                cfg,
                primary: OnceLock::new(),
                inodes: Inodes::new(),
                subs: Published::new(HashMap::new()),
                sub_load: Mutex::new(HashMap::new()),
                sub_failed: Mutex::new(HashMap::new()),
                notify: RwLock::new(None),
                net,
                unsigned: Published::new(UnsignedMap::new()),
                unsigned_bad: Mutex::new(Default::default()),
                unsigned_due: Default::default(),
                unsigned_scan: Mutex::new(()),
                epoch: Instant::now(),
            }),
        };
        let primary = db.shared.cfg.archos;
        let sub = db.sub(primary)?;
        let _ = db.shared.primary.set(sub);
        db.load_ldso_extra();
        // watched from before the first scan: nothing added in between is
        // missed
        #[cfg(feature = "watch")]
        let watcher = db.watch_unsigned();
        // the unsigned images are known before any lookup (later scans
        // don't hold lookups up)
        db.scan_unsigned();
        #[cfg(feature = "watch")]
        if let Some(w) = watcher {
            db.spawn_unsigned_watcher(w);
        }
        Ok(db)
    }

    /// Load the databases of [`Config::ldso_extra`] not loaded yet.
    fn load_ldso_extra(&self) {
        for &ao in &self.shared.cfg.ldso_extra {
            if ao == self.shared.cfg.archos || self.shared.subs.read().contains_key(&ao) {
                continue;
            }
            if let Err(e) = self.sub(ao) {
                crate::log!("apkgdb: {ao} libraries unavailable for ld.so.cache: {e}");
            }
        }
    }

    /// Configuration in use.
    pub fn config(&self) -> &Config {
        &self.shared.cfg
    }

    /// Database name.
    pub fn name(&self) -> &str {
        &self.shared.cfg.name
    }

    /// Platform of the primary database.
    pub fn archos(&self) -> ArchOs {
        self.shared.cfg.archos
    }

    /// Active release channel.
    pub fn channel(&self) -> String {
        self.shared.channel.read().clone()
    }

    /// Switch the release channel used to resolve partial names. Applies
    /// to every platform's database.
    pub fn set_channel(&self, channel: &str) {
        self.shared.channel.replace(Arc::new(channel.to_string()));
    }

    /// Set the virtual-file change callback.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn set_notify(&self, f: NotifyFn) {
        *self.shared.notify.write_or_recover() = Some(f);
    }

    fn store_path(&self, ao: ArchOs) -> PathBuf {
        let c = &self.shared.cfg;
        c.path
            .join(format!("{}.{}.{}.apkgdb", c.name, ao.os, ao.arch))
    }

    /// Database for platform `ao`, created (and downloaded) on first use.
    ///
    /// A platform that fails to load is not tried again for a while, the
    /// same error being returned meanwhile: 10 minutes when the repository
    /// has no such database, 30 seconds for other failures (unreachable,
    /// server error). [`Db::update`] tries again regardless.
    pub fn sub(&self, ao: ArchOs) -> Result<Arc<SubDb>> {
        if let Some(p) = self.shared.primary.get()
            && p.archos == ao
        {
            return Ok(p.clone());
        }
        if let Some(s) = self.shared.subs.read().get(&ao) {
            return Ok(s.clone());
        }
        self.failed_before(ao)?;
        // one load per platform at a time: the others wait for its result
        let lock = self
            .shared
            .sub_load
            .lock_or_recover()
            .entry(ao)
            .or_default()
            .clone();
        let _g = lock.lock_or_recover();
        if let Some(s) = self.shared.subs.read().get(&ao) {
            return Ok(s.clone());
        }
        self.failed_before(ao)?;
        self.load_sub(ao).inspect_err(|e| {
            let wait = if e.is_not_found()
                || e.status_code().is_some_and(|c| (400..500).contains(&c))
                || matches!(e, Error::Integrity(_) | Error::Format(_))
            {
                SUB_MISSING_RETRY
            } else {
                SUB_FAILED_RETRY
            };
            self.shared
                .sub_failed
                .lock_or_recover()
                .insert(ao, (Instant::now() + wait, copy_error(e)));
        })
    }

    /// The error of the last attempt to load `ao`'s database, while it is
    /// not to be tried again.
    fn failed_before(&self, ao: ArchOs) -> Result<()> {
        let mut failed = self.shared.sub_failed.lock_or_recover();
        match failed.get(&ao) {
            Some((until, e)) if Instant::now() < *until => Err(copy_error(e)),
            Some(_) => {
                failed.remove(&ao);
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Load (download if there is no local copy) `ao`'s database and add
    /// it to the opened ones. Called with its `sub_load` lock held.
    fn load_sub(&self, ao: ArchOs) -> Result<Arc<SubDb>> {
        let sub = Arc::new(SubDb {
            archos: ao,
            store: Published::new(Store::load(self.store_path(ao))),
            ldso: RwLock::new(None),
            ldso_gen: Default::default(),
            ldso_build: Mutex::new(()),
            update_lock: Mutex::new(()),
        });
        if sub.version().is_empty() {
            // nothing local yet: this must succeed, unless unsigned images
            // are configured, which work without any database
            match self.update_sub(&sub) {
                Err(e) if e.is_unreachable() && self.shared.cfg.unsigned.is_some() => {
                    crate::log!(
                        "apkgdb: {} database unavailable ({e}), serving unsigned packages only",
                        ao
                    );
                }
                r => {
                    r?;
                }
            }
        }
        self.shared.subs.update(|m| {
            let mut m = m.clone();
            m.insert(ao, sub.clone());
            m
        });
        Ok(sub)
    }

    /// The primary (host platform) database.
    pub fn primary(&self) -> Arc<SubDb> {
        self.primary_ref().clone()
    }

    fn primary_ref(&self) -> &Arc<SubDb> {
        self.shared
            .primary
            .get()
            .expect("primary database is created at open")
    }

    /// Platforms with an opened database.
    pub fn subs(&self) -> Vec<ArchOs> {
        let mut v: Vec<ArchOs> = self.shared.subs.read().keys().copied().collect();
        v.sort();
        v
    }

    /// The loaded databases (the primary one, and those other platforms
    /// opened since), sorted by platform name.
    /// The daemon's status as (key, value) pairs, in a fixed order:
    /// `version` and `build` (of this build), `platform` (the primary
    /// database's), `database` (name), `channel`, `prefix` (repository URL),
    /// and `repository`: `offline`, `unreachable` (downloads fail at once
    /// for now) or `reachable`. Later versions may add keys.
    pub fn status(&self) -> Vec<(&'static str, String)> {
        let net = &self.shared.net;
        let repo = if net.is_offline() {
            "offline"
        } else if net.is_down() {
            "unreachable"
        } else {
            "reachable"
        };
        vec![
            ("version", crate::VERSION.to_string()),
            ("build", crate::BUILD_DATE.to_string()),
            ("platform", self.archos().to_string()),
            ("database", self.name().to_string()),
            ("channel", self.channel().to_string()),
            ("prefix", self.shared.cfg.prefix.clone()),
            ("repository", repo.to_string()),
            ("cache_mem_used", crate::cache_used().to_string()),
            ("cache_mem_budget", crate::cache_budget().to_string()),
        ]
    }

    pub fn databases(&self) -> Vec<crate::provides::DatabaseInfo> {
        let primary = self.shared.cfg.archos;
        let subs: Vec<Arc<SubDb>> = self.shared.subs.read().values().cloned().collect();
        let mut out: Vec<_> = subs
            .iter()
            .map(|s| crate::provides::DatabaseInfo {
                name: self.name().to_string(),
                archos: s.archos,
                version: s.version(),
                packages: s.store.read().len() as u64,
                primary: s.archos == primary,
            })
            .collect();
        out.sort_by_cached_key(|d| d.archos.to_string());
        out
    }

    /// Version stamp of the primary database.
    pub fn version(&self) -> String {
        self.primary().version()
    }

    /// When the primary database was last checked against the repository
    /// successfully (whether or not it changed), by this or any other
    /// process sharing the data directory; `None` if never. The index's
    /// age is `SystemTime::now()` minus this.
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.primary().last_checked()
    }

    /// Switch offline mode (see [`Config::offline`]): while on, nothing is
    /// downloaded and network access fails with [`Error::Unreachable`].
    /// Cached package blocks and the local index stay usable.
    pub fn set_offline(&self, offline: bool) {
        self.shared.net.set_offline(offline);
    }

    /// Whether offline mode is on.
    pub fn is_offline(&self) -> bool {
        self.shared.net.is_offline()
    }

    /// Check every opened database for updates. Returns true if anything
    /// changed.
    pub fn update(&self) -> Result<bool> {
        // retry those that failed to load (offline at start)
        self.shared.sub_failed.lock_or_recover().clear();
        self.load_ldso_extra();
        let subs: Vec<Arc<SubDb>> = self.shared.subs.read().values().cloned().collect();
        let mut changed = false;
        let mut err = None;
        for s in subs {
            match self.update_sub(&s) {
                Ok(c) => changed |= c,
                Err(e) => {
                    crate::log!("apkgdb: update of {}/{} failed: {e}", self.name(), s.archos);
                    err = Some(e);
                }
            }
        }
        match err {
            Some(e) if !changed => Err(e),
            _ => Ok(changed),
        }
    }

    fn db_url(&self, ao: ArchOs, file: &str) -> String {
        let c = &self.shared.cfg;
        format!("{}db/{}/{}/{}/{}", c.prefix, c.name, ao.os, ao.arch, file)
    }

    fn update_sub(&self, sub: &SubDb) -> Result<bool> {
        let _g = sub.update_lock.lock_or_recover();
        let ao = sub.archos;
        let current = sub.version();

        let token = self.shared.net.get_ok(&self.db_url(ao, "LATEST.jwt"))?;
        let token = String::from_utf8_lossy(&token).trim().to_string();
        if token == "NEW" {
            // repository exists but has no database yet
            sub.store.read().mark_checked();
            return Ok(false);
        }
        let t = jwt::verify_db_token(&token)?;
        let version = t
            .payload
            .get("ver")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or_else(|| Error::Integrity("invalid version in signed jwt".into()))?
            .to_string();
        if version == current {
            sub.store.read().mark_checked();
            return Ok(false);
        }

        let mut data = None;
        let mut delta = false;
        if !current.is_empty() {
            crate::log!(
                "apkgdb: Downloading {} database delta to version {version} ...",
                self.name()
            );
            match self
                .shared
                .net
                .get(&self.db_url(ao, &format!("{current}-{version}.bin")))
            {
                Ok((200, body)) => {
                    data = Some(body);
                    delta = true;
                }
                Ok((status, _)) => {
                    crate::log!(
                        "apkgdb: Delta download failed with status {status}, will download full database"
                    )
                }
                Err(e) => {
                    crate::log!("apkgdb: Delta download failed ({e}), will download full database")
                }
            }
        }
        let data = match data {
            Some(d) => d,
            None => {
                crate::log!(
                    "apkgdb: Downloading {} database version {version} ...",
                    self.name()
                );
                self.shared
                    .net
                    .get_ok(&self.db_url(ao, &format!("{version}.bin")))?
            }
        };

        let parsed = apdb::parse(&data)?;
        drop(data);
        if parsed.name != self.name() {
            return Err(Error::Integrity(format!(
                "invalid database, was expecting {} but downloaded database was for {}",
                self.name(),
                parsed.name
            )));
        }
        crate::log!(
            "apkgdb: reading database generated on {} ({} packages, {} pins, signed by {})",
            timefmt::human(parsed.created),
            parsed.packages.len(),
            parsed.pins.len(),
            parsed.signer
        );
        let stamp = timefmt::stamp(parsed.created);
        // a full database carries the complete pin set; a delta only changes
        let pins = if delta {
            PinUpdate::Merge(parsed.pins)
        } else {
            PinUpdate::Replace(parsed.pins)
        };
        let added = self.apply_update(sub, &stamp, parsed.packages, pins)?;
        crate::log!(
            "apkgdb: {}/{} now at version {stamp} ({added} new packages)",
            self.name(),
            ao
        );
        self.ldso_changed(sub);
        Ok(true)
    }

    /// Merge `records` and `pins` into `sub`'s index as version `stamp`
    /// (with its `update_lock` held). The new index is made aside: lookups
    /// go on with the current one meanwhile, and see the new one once this
    /// returns.
    fn apply_update(
        &self,
        sub: &SubDb,
        stamp: &str,
        records: Vec<apdb::PackageRecord>,
        pins: PinUpdate,
    ) -> Result<usize> {
        let current = sub.store.load();
        let (res, new) = current.merged(stamp, records, pins);
        drop(current);
        if let Some(new) = new {
            self.publish_store(sub, new);
        }
        res
    }

    /// What `sub`'s ld.so.cache is built from changed: drop it (it is
    /// built again on next use), and tell the kernel to forget its copy.
    fn ldso_changed(&self, sub: &SubDb) {
        sub.ldso_gen.fetch_add(1, Ordering::AcqRel);
        let was = sub.ldso.write_or_recover().take();
        if was.is_some()
            && sub.archos == self.shared.cfg.archos
            && let Some(n) = self.shared.notify.read_or_recover().as_ref()
        {
            n(LDSO_INO, 0, &[]);
        }
        // the primary database's cache includes these platforms' libraries
        let primary = self.shared.cfg.archos;
        if sub.archos != primary && self.shared.cfg.ldso_extra.contains(&sub.archos) {
            let p = self.shared.subs.read().get(&primary).cloned();
            if let Some(p) = p {
                self.ldso_changed(&p);
            }
        }
    }

    fn build_ldso(&self, sub: &SubDb) -> Vec<u8> {
        // the other platforms' libraries, from the databases loaded (a
        // database loaded later rebuilds this)
        let extra: Vec<Arc<SubDb>> = if sub.archos == self.shared.cfg.archos {
            let subs = self.shared.subs.read();
            self.shared
                .cfg
                .ldso_extra
                .iter()
                .filter(|&&ao| ao != sub.archos)
                .filter_map(|ao| subs.get(ao).cloned())
                .collect()
        } else {
            Vec::new()
        };
        let store = sub.store.load();
        let extra_stores: Vec<_> = extra.iter().map(|s| s.store.load()).collect();
        let unsigned = self.shared.unsigned.load();
        let unsigned_entries = std::iter::once(sub.archos)
            .chain(extra.iter().map(|s| s.archos))
            .filter_map(|ao| unsigned.get(&ao))
            .flat_map(|m| m.values().flat_map(|img| &img.ldso));
        let uniq = newest_libs(
            store.ldso_entries(),
            extra_stores.iter().flat_map(|s| s.ldso_entries()),
            unsigned_entries,
        );
        let mut entries: Vec<&ldcache::Entry> = uniq.into_values().collect();
        ldcache::sort(&mut entries);
        crate::log!(
            "apkgdb: built ld.so.cache containing {} libs",
            entries.len()
        );
        ldcache::build(&entries)
    }

    /// The merged `ld.so.cache` of the primary database.
    pub fn ldso_cache(&self) -> Arc<Vec<u8>> {
        // unsigned images added or removed change it
        self.scan_unsigned();
        let sub = self.primary();
        loop {
            if let Some(d) = sub.ldso.read_or_recover().as_ref() {
                return d.clone();
            }
            let _build = sub.ldso_build.lock_or_recover();
            if let Some(d) = sub.ldso.read_or_recover().as_ref() {
                return d.clone();
            }
            let generation = sub.ldso_gen.load(Ordering::Acquire);
            let data = Arc::new(self.build_ldso(&sub));
            let mut slot = sub.ldso.write_or_recover();
            if sub.ldso_gen.load(Ordering::Acquire) == generation {
                *slot = Some(data.clone());
                return data;
            }
            // changed while building: build again
        }
    }

    /// All package names of the primary database, in natural order.
    pub fn list(&self) -> Vec<String> {
        self.primary().list()
    }

    // ---- name resolution ------------------------------------------------

    /// Resolve `name` as found in the database root (`/pkg/main/<name>`).
    pub fn lookup(&self, name: &str) -> Result<Lookup> {
        if name == "ld.so.cache" {
            return Ok(Lookup::LdsoCache);
        }
        if !name.contains('.') {
            return Err(Error::NotFound);
        }
        let primary = self.primary_ref();
        let other;
        let (sub, bare): (&SubDb, _) = match ArchOs::split_suffix(name) {
            Some((bare, ao)) if ao == primary.archos => (primary, Some(bare)),
            Some((bare, ao)) => {
                other = self.sub(ao)?;
                (&other, Some(bare))
            }
            None => (primary, None),
        };
        if self.shared.cfg.unsigned.is_some() {
            let ao = sub.archos;
            if let Some(l) = self.lookup_unsigned(ao, name) {
                return Ok(l);
            }
            if let Some(bare) = bare
                && let Some(l) = self.lookup_unsigned(ao, bare)
            {
                return Ok(l);
            }
        }
        match self.lookup_in(sub, name) {
            Err(e) if e.is_not_found() && bare.is_some() => self.lookup_in(sub, bare.unwrap()),
            r => r,
        }
    }

    /// Resolve `name` among the unsigned images of platform `ao`: its exact
    /// full name is the package root, a prefix ending at a `.` links to
    /// the latest matching version.
    fn lookup_unsigned(&self, ao: ArchOs, name: &str) -> Option<Lookup> {
        self.scan_unsigned();
        let st = self.shared.unsigned.read();
        let pkgs = st.get(&ao)?;
        if let Some(img) = pkgs.get(name) {
            let p = img.pkg.clone();
            drop(st);
            return Some(Lookup::PackageRoot(self.register(p, None)));
        }
        // the names starting with `name` follow it in byte order
        let best = pkgs
            .range::<str, _>((std::ops::Bound::Included(name), std::ops::Bound::Unbounded))
            .take_while(|(full, _)| full.starts_with(name))
            .filter(|(full, _)| full[name.len()..].starts_with('.'))
            .max_by(|a, b| cmp_collated(a.0, b.0))
            .map(|(_, img)| img.pkg.clone());
        drop(st);
        best.map(|p| Lookup::PackageLink(self.register(p, None)))
    }

    /// Names of the unsigned images being served (see [`Config::unsigned`]),
    /// for the primary platform.
    pub fn list_unsigned(&self) -> Vec<String> {
        self.scan_unsigned();
        let st = self.shared.unsigned.read();
        let mut v: Vec<String> = st
            .get(&self.shared.cfg.archos)
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        crate::collate::natural_sort(&mut v);
        v
    }

    /// Rescan the unsigned directory (at most once per [`UNSIGNED_RESCAN`]).
    /// One thread scans while the others go on with the images found
    /// before: lookups are never held up by a scan.
    fn scan_unsigned(&self) {
        if self.shared.cfg.unsigned.is_none() {
            return;
        }
        let now = self.shared.epoch.elapsed().as_millis() as u64;
        let due = self.shared.unsigned_due.load(Ordering::Acquire);
        if now < due
            || self
                .shared
                .unsigned_due
                .compare_exchange(
                    due,
                    now + UNSIGNED_RESCAN.as_millis() as u64,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_err()
        {
            return;
        }
        self.rescan_unsigned();
    }

    /// Rescan the unsigned directory now (the watcher saw it change), and
    /// put the next scan on access [`UNSIGNED_RESCAN`] from now.
    #[cfg(feature = "watch")]
    fn rescan_unsigned_now(&self) {
        let now = self.shared.epoch.elapsed().as_millis() as u64;
        self.shared
            .unsigned_due
            .store(now + UNSIGNED_RESCAN.as_millis() as u64, Ordering::Release);
        self.rescan_unsigned();
    }

    /// Scan the unsigned directory: read the images that are new or
    /// changed, drop those that are gone.
    fn rescan_unsigned(&self) {
        let Some(dir) = &self.shared.cfg.unsigned else {
            return;
        };
        let _scan = self.shared.unsigned_scan.lock_or_recover();
        // (platform, full name, path, size, key) of each image
        let mut files = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let fname = e.file_name().to_string_lossy().into_owned();
                let Some(full) = fname.strip_suffix(".squashfs") else {
                    continue;
                };
                let Some((_, ao)) = ArchOs::split_suffix(full) else {
                    continue;
                };
                let path = e.path();
                let Ok(m) = std::fs::metadata(&path) else {
                    continue;
                };
                if !m.is_file() {
                    continue;
                }
                // this version of the file: a rebuilt image is a new package
                let mtime = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                let key = crate::sig::sha256(
                    format!("unsigned\0{}\0{}\0{mtime}", path.display(), m.len()).as_bytes(),
                );
                files.push((ao, full.to_string(), path, m.len(), key));
            }
        }
        // the images already known, and those known to be unreadable
        let (mut found, unchanged) = {
            let st = self.shared.unsigned.load();
            let bad = self.shared.unsigned_bad.lock_or_recover();
            let mut found = UnsignedMap::new();
            let mut rest = Vec::new();
            for f in files {
                let (ao, full, _, _, key) = &f;
                match st.get(ao).and_then(|m| m.get(full)) {
                    Some(img) if img.key == *key => {
                        found
                            .entry(*ao)
                            .or_default()
                            .insert(full.clone(), img.clone());
                    }
                    _ if bad.contains(key) => {}
                    _ => rest.push(f),
                }
            }
            let kept: usize = found.values().map(BTreeMap::len).sum();
            let before: usize = st.values().map(BTreeMap::len).sum();
            files = rest;
            (found, kept == before)
        };
        let mut changed = !unchanged;
        let mut bad = Vec::new();
        for (ao, full, path, size, key) in files {
            let fname = format!("{full}.squashfs");
            let (inodes, ldso, provides) = match read_unsigned(&path, &full) {
                Ok(r) => r,
                Err(e) => {
                    crate::log!("apkgdb: skipping unsigned {fname}: {e}");
                    bad.push(key);
                    continue;
                }
            };
            crate::log!("apkgdb: add UNSIGNED package {full} ({ao})");
            let pkg = Arc::new(Package::new_unsigned(
                full.clone(),
                key,
                path,
                size,
                inodes,
                ao,
                self.shared.net.clone(),
            ));
            found.entry(ao).or_default().insert(
                full,
                Arc::new(UnsignedImage {
                    key,
                    pkg,
                    ldso,
                    provides,
                }),
            );
            changed = true;
        }
        self.shared.unsigned_bad.lock_or_recover().extend(bad);
        if changed {
            self.shared.unsigned.replace(Arc::new(found));
        }
        if changed {
            // the merged ld.so.cache includes the unsigned libraries
            if let Some(p) = self.shared.primary.get() {
                self.ldso_changed(p);
            }
        }
    }

    /// Start watching the unsigned directory, if there is one; `None`
    /// (logged) when it can't be watched: scans on access still find
    /// changes then.
    #[cfg(feature = "watch")]
    fn watch_unsigned(&self) -> Option<oscall::fs::Watcher> {
        let dir = self.shared.cfg.unsigned.as_ref()?;
        match oscall::fs::Watcher::new(dir.as_os_str()) {
            Ok(w) => Some(w),
            Err(e) => {
                crate::log!(
                    "apkgdb: cannot watch {} ({e}): unsigned images are found on access only",
                    dir.display()
                );
                None
            }
        }
    }

    /// Rescan the unsigned directory whenever an image in it changes,
    /// once the changes settle (see [`UNSIGNED_SETTLE`]), from a thread
    /// of its own that ends with the database.
    #[cfg(feature = "watch")]
    fn spawn_unsigned_watcher(&self, w: oscall::fs::Watcher) {
        let shared = Arc::downgrade(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("apkg-unsigned".into())
            .spawn(move || {
                let mut buf = vec![0u8; 16 * 1024];
                // since when changes wait for a scan
                let mut pending: Option<Instant> = None;
                loop {
                    let timeout = if pending.is_some() {
                        UNSIGNED_SETTLE
                    } else {
                        UNSIGNED_WATCH_POLL
                    };
                    let changed = match w.read(&mut buf, Some(timeout)) {
                        // a change without a name: anything may have changed
                        Ok(mut c) => {
                            c.any(|c| c.name().is_none_or(|n| n.ends_with(b".squashfs")))
                        }
                        Err(e) if e.kind() == oscall::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            crate::log!(
                                "apkgdb: watching unsigned images failed ({e}): they are found on access only"
                            );
                            return;
                        }
                    };
                    // the database is gone: stop
                    let Some(shared) = shared.upgrade() else {
                        return;
                    };
                    let since = match (changed, pending) {
                        (true, None) => {
                            pending = Some(Instant::now());
                            continue;
                        }
                        (_, Some(since)) => since,
                        (false, None) => continue,
                    };
                    // still being written: wait until quiet, but not forever
                    if changed && since.elapsed() < UNSIGNED_SETTLE_MAX {
                        continue;
                    }
                    pending = None;
                    Db { shared }.rescan_unsigned_now();
                }
            });
        if let Err(e) = spawned {
            crate::log!("apkgdb: cannot watch unsigned images ({e}): found on access only");
        }
    }

    fn lookup_in(&self, sub: &SubDb, name: &str) -> Result<Lookup> {
        if !name.contains('.') {
            return Err(Error::NotFound);
        }
        let store = sub.store.read();
        if let Some(p) = store.get(name) {
            return Ok(Lookup::PackageRoot(
                self.instantiate(&store, p, sub.archos, None)?,
            ));
        }
        // the channel only matters with pins
        let p = if store.has_pins() {
            let channel = self.shared.channel.read();
            resolve(&store, &channel, name, true)
        } else {
            resolve(&store, LATEST_CHANNEL, name, true)
        }
        .ok_or(Error::NotFound)?;
        Ok(Lookup::PackageLink(
            self.instantiate(&store, p, sub.archos, None)?,
        ))
    }

    // ---- provided paths ---------------------------------------------------

    /// The packages that provide `path` (e.g. `bin/python3`), best first,
    /// from the index of `archos`'s database (loaded, and downloaded if
    /// needed, on first use); empty when none does.
    ///
    /// Packages are grouped by name without version
    /// (`dev-lang.python.core`). In each group, the version that name
    /// resolves to (pins included) is used when it has the path, else the
    /// newest version that does. Groups whose resolved version has the
    /// path come first, then by name.
    ///
    /// Unsigned images (see [`Config::unsigned`]) provide paths too, as
    /// their metadata would list them; they win over the database for
    /// their name like [`Db::lookup`] does: the newest unsigned image of a
    /// name is its current version.
    pub fn provided(&self, archos: ArchOs, path: &str) -> Result<Vec<crate::Provided>> {
        let sub = self.sub(archos)?;
        let store = sub.store.load();
        let channel = self.shared.channel.load();
        self.scan_unsigned();
        let unsigned = self.shared.unsigned.load();
        let mut current = Current::new(&store, &channel, unsigned.get(&archos));
        let cands = current.candidates(store.provides(), path);
        Ok(choose(&mut current, path, cands))
    }

    /// Every provided path starting with `prefix` in `archos`'s database,
    /// in byte order, with its best provider (see [`Db::provided`]); at
    /// most `limit` of them,
    /// starting after the path `after` (empty: from the start), to resume
    /// a listing.
    ///
    /// With `collapse`, a path going on past the next `/` after `prefix`
    /// is cut there and listed once as a directory (mode `S_IFDIR`, no
    /// package): `man/` lists `man/man1/`, `man/man3/`, ...
    pub fn list_provided(
        &self,
        archos: ArchOs,
        prefix: &str,
        after: &str,
        collapse: bool,
        limit: usize,
    ) -> Result<Vec<crate::Provided>> {
        use crate::provides::{S_IFDIR, past_dir};
        let sub = self.sub(archos)?;
        let store = sub.store.load();
        let channel = self.shared.channel.load();
        self.scan_unsigned();
        let unsigned = self.shared.unsigned.load();
        // the same packages provide many of the paths of a page
        let mut current = Current::new(&store, &channel, unsigned.get(&archos));
        let t = store.provides();
        // the next path is the first `>= from` (`> from` unless inclusive),
        // in the database's index or in any unsigned image
        let (mut from, mut inclusive) = (prefix.to_string(), true);
        if !after.is_empty() {
            let resume = if after.ends_with('/') {
                (past_dir(after), true)
            } else {
                (after.to_string(), false)
            };
            if resume.0.as_str() >= prefix {
                (from, inclusive) = resume;
            }
        }
        let mut out = Vec::new();
        while out.len() < limit {
            let signed = t.and_then(|t| {
                let i = if inclusive {
                    t.lower_bound(&from)
                } else {
                    t.upper_bound(&from)
                };
                (i < t.len()).then(|| t.path(i))
            });
            let Some(path) = current
                .unsigned
                .iter()
                .filter_map(|&(_, img)| img.seek(&from, inclusive))
                .map(|p| p.path.as_str())
                .chain(signed)
                .min()
            else {
                break;
            };
            let Some(rest) = path.strip_prefix(prefix) else {
                break;
            };
            if collapse && let Some(k) = rest.find('/') {
                let dir = &path[..prefix.len() + k + 1];
                out.push(crate::Provided {
                    path: dir.to_string(),
                    package: String::new(),
                    mode: S_IFDIR | 0o755,
                    size: 0,
                    symlink: None,
                    current: true,
                });
                (from, inclusive) = (past_dir(dir), true);
                continue;
            }
            let cands = current.candidates(t, path);
            if let Some(best) = choose(&mut current, path, cands).into_iter().next() {
                out.push(best);
            }
            (from, inclusive) = (path.to_string(), false);
        }
        Ok(out)
    }

    /// Packages of `archos`'s database whose full name starts with
    /// `prefix`, in version order, starting after the name `after` (empty:
    /// from the start), at most `limit` of them; unsigned images included.
    /// Unless `all`, only the current version of each package (see
    /// [`PackageInfo::current`](crate::provides::PackageInfo::current)).
    pub fn list_packages(
        &self,
        archos: ArchOs,
        prefix: &str,
        after: &str,
        all: bool,
        limit: usize,
    ) -> Result<Vec<crate::provides::PackageInfo>> {
        use crate::provides::PackageInfo;
        use std::ops::Bound;
        let sub = self.sub(archos)?;
        let after_key = Key::of(&[after]);
        let wanted = |name: &str| {
            name.starts_with(prefix)
                && (after.is_empty()
                    || crate::collate::collated(name.bytes())
                        .cmp(after_key.as_bytes().iter().copied())
                        .is_gt())
        };
        // unsigned images win for their name and every prefix of it, the
        // latest of several
        let unsigned: Vec<(String, u64)> = {
            self.scan_unsigned();
            let st = self.shared.unsigned.read();
            st.get(&archos)
                .map(|m| {
                    m.iter()
                        .map(|(n, img)| (n.clone(), img.pkg.size()))
                        .collect()
                })
                .unwrap_or_default()
        };
        let mut newest_unsigned: HashMap<&str, &str> = HashMap::new();
        for (n, _) in &unsigned {
            let e = newest_unsigned.entry(unversioned(n)).or_insert(n);
            if cmp_collated(n, e).is_gt() {
                *e = n;
            }
        }
        let unsigned_names: std::collections::HashSet<&str> =
            unsigned.iter().map(|(n, _)| n.as_str()).collect();
        let mut out: Vec<PackageInfo> = unsigned
            .iter()
            .filter(|(n, _)| wanted(n))
            .map(|(n, size)| PackageInfo {
                name: n.clone(),
                base: unversioned(n).to_string(),
                size: *size,
                current: newest_unsigned.get(unversioned(n)) == Some(&n.as_str()),
                unsigned: true,
            })
            .filter(|p| all || p.current)
            .collect();
        let has_unsigned = !out.is_empty();

        let store = sub.store.load();
        let channel = self.shared.channel.load();
        // Names starting with `prefix` all have keys starting with the key
        // of `prefix` cut before its last run of digits (`foo.1` also
        // matches `foo.12`, whose key differs from the 2nd byte of the
        // run on): the listing walks those keys only, from `after` on.
        let stem_len = prefix.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let stem = Key::of(&[&prefix[..stem_len]]);
        let stem = stem.as_bytes();
        let (mut from, mut inclusive) = (stem.to_vec(), true);
        if !after.is_empty() && after_key.as_bytes() >= stem {
            (from, inclusive) = (after_key.as_bytes().to_vec(), false);
        }
        // the current version of the last name without version seen (the
        // versions of a name are next to each other)
        let mut memo: Option<(&str, Option<&str>)> = None;
        // versions of the current name passed over one by one
        let mut passed = 0;
        let mut signed = 0;
        'walk: loop {
            let bound = if inclusive {
                Bound::Included(&from[..])
            } else {
                Bound::Excluded(&from[..])
            };
            let mut jump = None;
            for (key, p) in store.packages_from(bound) {
                if signed >= limit || !key.starts_with(stem) {
                    break 'walk;
                }
                if !p.name.starts_with(prefix) || unsigned_names.contains(p.name.as_str()) {
                    continue;
                }
                let base = unversioned(&p.name);
                let cur = match memo {
                    Some((b, cur)) if b == base => cur,
                    _ => {
                        passed = 0;
                        let cur = if newest_unsigned.contains_key(base) {
                            None
                        } else {
                            resolve(&store, &channel, base, false).map(|r| r.name.as_str())
                        };
                        memo = Some((base, cur));
                        cur
                    }
                };
                let current = cur == Some(p.name.as_str());
                if !all && !current {
                    // only the current version of this name is listed:
                    // go to it, or past all its versions (walking is
                    // cheaper than a new search for a few)
                    passed += 1;
                    if base.len() < p.name.len() && passed > 4 {
                        let to = match cur {
                            Some(c) if cmp_collated(c, &p.name).is_gt() => Key::of(&[c]),
                            _ => {
                                let mut k = Key::of(&[base]);
                                // '.' + 1: past every `base.*`
                                k.push(b'/');
                                k
                            }
                        };
                        jump = Some(to.as_bytes().to_vec());
                        break;
                    }
                    continue;
                }
                signed += 1;
                out.push(PackageInfo {
                    name: p.name.clone(),
                    base: base.to_string(),
                    size: p.size,
                    current,
                    unsigned: false,
                });
            }
            match jump {
                Some(to) => (from, inclusive) = (to, true),
                None => break,
            }
        }
        if has_unsigned {
            // signed packages come in order: merge the unsigned ones
            out.sort_by(|a, b| cmp_collated(&a.name, &b.name));
        }
        out.truncate(limit);
        Ok(out)
    }

    /// Find a package by (partial) name and return it. Partial names resolve
    /// to the latest matching version.
    pub fn find(&self, name: &str) -> Result<Arc<Package>> {
        match self.lookup(name)? {
            Lookup::PackageRoot(p) | Lookup::PackageLink(p) => Ok(p),
            Lookup::LdsoCache => Err(Error::NotFound),
        }
    }

    /// The instance of `p` (of `archos`'s database), made if there is
    /// none; its inodes start at `at` if it has none yet (else the next
    /// free ones).
    fn instantiate(
        &self,
        store: &Store,
        p: &crate::store::StoredPackage,
        archos: ArchOs,
        at: Option<u64>,
    ) -> Result<Arc<Package>> {
        // the slot recorded in the index, without a shared lock: the usual
        // case (a package looked up before)
        if let Some(pkg) = store
            .hint(p)
            .and_then(|i| self.shared.inodes.slot(i))
            .filter(|slot| slot.hash == p.hash)
            .and_then(Slot::package)
        {
            return Ok(pkg);
        }
        if let Some((pkg, i)) = self.live(&p.hash) {
            store.set_hint(p, i);
            return Ok(pkg);
        }
        let c = &self.shared.cfg;
        let meta = store.read_meta(p)?;
        let pkg = Arc::new(Package::new(
            p.name.clone(),
            p.hash,
            p.size,
            p.inodes,
            p.path.clone(),
            format!("{}dist/{}/{}", c.prefix, c.name, http::escape_path(&p.path)),
            self.shared.net.clone(),
            local_path(&c.path, &c.name, &p.path),
            p.header.clone(),
            p.sig.clone(),
            meta,
            archos,
        ));
        let (pkg, i) = self.register_slot(pkg, at);
        store.set_hint(p, i);
        Ok(pkg)
    }

    /// The instance of the package of `hash` if there is one, with its
    /// slot number.
    fn live(&self, hash: &[u8; 32]) -> Option<(Arc<Package>, u32)> {
        let inodes = &self.shared.inodes;
        let i = *inodes.write.lock_or_recover().by_hash.get(hash)?;
        Some((inodes.slot(i)?.package()?, i))
    }

    /// Make `pkg` the instance for its hash, unless there is one already
    /// (which is returned then). A package seen before gets its inodes
    /// back, else new ones (at `at`, or the next free ones).
    fn register(&self, pkg: Arc<Package>, at: Option<u64>) -> Arc<Package> {
        self.register_slot(pkg, at).0
    }

    /// [`Db::register`], also returning the package's slot number.
    fn register_slot(&self, pkg: Arc<Package>, at: Option<u64>) -> (Arc<Package>, u32) {
        let inodes = &self.shared.inodes;
        let mut w = inodes.write.lock_or_recover();
        let since = now_secs();
        if let Some(&i) = w.by_hash.get(pkg.hash())
            && let Some(slot) = inodes.slot(i)
        {
            let mut live = slot.live.write_or_recover();
            if let Some(p) = live.pkg.upgrade() {
                return (p, i);
            }
            // made again after it was dropped: same inodes
            pkg.set_start_ino(slot.start);
            live.pkg = Arc::downgrade(&pkg);
            live.keep = Some(pkg.clone());
            live.since = since;
            return (pkg, i);
        }
        // allocate inodes: one for the symlink, then the image's inodes
        let start = at.unwrap_or(inodes.next.load(Ordering::Relaxed));
        pkg.set_start_ino(start);
        let i = inodes.insert(
            &mut w,
            Slot {
                start,
                hash: *pkg.hash(),
                archos: pkg.archos(),
                count: pkg.inode_count(),
                live: RwLock::new(Live {
                    pkg: Arc::downgrade(&pkg),
                    keep: Some(pkg.clone()),
                    since,
                }),
            },
        );
        drop(w);
        crate::log!("apkgdb: spawned package {} (inode {start})", pkg.name());
        (pkg, i)
    }

    /// Make `store` the index of `sub`, with the slots of the packages it
    /// shares with the current one recorded (see [`Store::hint`]). A slot
    /// added meanwhile is found the slow way, then recorded.
    fn publish_store(&self, sub: &SubDb, store: Store) {
        {
            let w = self.shared.inodes.write.lock_or_recover();
            for (hash, &i) in &w.by_hash {
                if let Some(p) = store.get_by_hash(hash) {
                    store.set_hint(p, i);
                }
            }
        }
        sub.store.replace(Arc::new(store));
    }

    /// Make again the package of the slot at `start`, dropped while idle:
    /// from its database's index, or the unsigned image of the same file.
    fn revive(&self, start: u64, hash: [u8; 32], archos: ArchOs) -> Result<Arc<Package>> {
        let sub = self.sub(archos)?;
        {
            let store = sub.store.read();
            if let Some(p) = store.get_by_hash(&hash) {
                return self.instantiate(&store, p, archos, Some(start));
            }
        }
        self.scan_unsigned();
        let p = self
            .shared
            .unsigned
            .read()
            .get(&archos)
            .and_then(|m| m.values().find(|img| img.key == hash))
            .map(|img| img.pkg.clone())
            .ok_or(Error::NotFound)?;
        Ok(self.register(p, Some(start)))
    }

    /// The instances alive.
    fn instances(&self) -> Vec<Arc<Package>> {
        self.shared
            .inodes
            .slots
            .iter()
            .filter_map(Slot::package)
            .collect()
    }

    /// One step of background downloading: fill in the missing blocks of
    /// the packages loaded in memory (used recently; see
    /// [`Db::unload_idle`]), most recently used first, downloading at most
    /// `max_bytes`. Blocks already on disk are verified along the way.
    /// Returns `None` when there is nothing to do (every loaded package is
    /// complete, or held back), else the bytes downloaded (0 when the step
    /// only verified local blocks). A package that fails is held back for
    /// a minute, doubling up to an hour, and blocks served corrupt are
    /// skipped for 10 minutes: nothing is downloaded in a loop. Call it
    /// while nothing else is reading: the daemon does when its FUSE server
    /// has been idle for 5 seconds. Filling doesn't count as use.
    pub fn fill_step(&self, max_bytes: u64) -> Result<Option<u64>> {
        let mut loaded = self.instances();
        loaded.retain(|p| p.is_open());
        loaded.sort_by_key(|p| std::cmp::Reverse(p.last_used()));
        for p in &loaded {
            // a package that fails is held back (with a growing delay) and
            // the others go on
            match p.fill_step(max_bytes) {
                Ok(Some(n)) => return Ok(Some(n)),
                Ok(None) => {}
                Err(e) => crate::log!("apkgdb: background download of {} failed: {e}", p.name()),
            }
        }
        Ok(None)
    }

    /// Unload from memory the packages not used for `max_idle`, keeping
    /// their cache files: an opened package holds its squashfs index, hash
    /// table and directory caches, which add up when many were touched. The
    /// next access reopens one from disk, without downloading anything, and
    /// its inode numbers stay the same. Returns how many were unloaded. The
    /// daemon runs this every minute with a 10-minute idle limit.
    ///
    /// The package objects themselves (metadata, names) of those idle that
    /// long are released too, whether they were opened or only looked up,
    /// and made again from the index when next used, still with the same
    /// inode numbers: memory does not grow with every package ever looked
    /// up.
    pub fn unload_idle(&self, max_idle: std::time::Duration) -> usize {
        let cutoff = std::time::SystemTime::now()
            .checked_sub(max_idle)
            .unwrap_or(std::time::UNIX_EPOCH);
        let kept: Vec<(Arc<Package>, u64, &Slot)> = self
            .shared
            .inodes
            .slots
            .iter()
            .filter_map(|s| {
                let live = s.live.read_or_recover();
                Some((live.keep.clone()?, live.since, s))
            })
            .collect();
        let mut unloaded = 0;
        let mut release = Vec::new();
        for (p, since, slot) in kept {
            if p.unload_if_idle(cutoff) {
                unloaded += 1;
            }
            let idle = match p.last_used() {
                Some(t) => t < cutoff,
                None => std::time::UNIX_EPOCH + Duration::from_secs(since) < cutoff,
            };
            if idle && !p.is_open() && self.findable(&p) {
                if let Some(t) = p.last_used()
                    && !p.is_unsigned()
                {
                    // the cache file's age tells other cleanups (and
                    // `clean_cache` once this is gone) when it was used
                    touch_if_older(p.local_path(), t);
                }
                release.push((p, slot));
            }
        }
        for (p, slot) in release {
            let mut live = slot.live.write_or_recover();
            if live.keep.as_ref().is_some_and(|k| Arc::ptr_eq(k, &p)) {
                // gone once nothing else holds it (`p` still does here:
                // not dropped with the lock held)
                live.keep = None;
            }
        }
        unloaded
    }

    /// Whether `p` can be made again (see [`Db::revive`]): its index (or
    /// unsigned image) still has it.
    fn findable(&self, p: &Package) -> bool {
        if p.is_unsigned() {
            return self
                .shared
                .unsigned
                .read()
                .get(&p.archos())
                .is_some_and(|m| m.values().any(|img| img.key == *p.hash()));
        }
        let sub = self.shared.subs.read().get(&p.archos()).cloned();
        sub.is_some_and(|s| s.store.read().get_by_hash(p.hash()).is_some())
    }

    /// Evict the least recently used cached packages until the cache meets
    /// [`Config::cache_max`] and [`Config::cache_min_free`] (capped by
    /// [`Config::cache_min_free_max`]; nothing to do
    /// when both are 0). Packages used in the last minute and unsigned
    /// images are never evicted; an evicted package open in memory is
    /// closed first, and reads in progress finish through their open file.
    /// Unlike [`Db::clean_cache`], this is a hard bound: it applies even
    /// while the repository is unreachable.
    pub fn trim_cache(&self) -> Result<crate::cache::CacheCleanup> {
        let c = &self.shared.cfg;
        crate::cache::trim(
            &c.path.join(&c.name),
            &|| self.instances(),
            &crate::cache::Limits::new(c.cache_max, c.cache_min_free, c.cache_min_free_max),
        )
    }

    /// Bytes of package data this process has downloaded: the cache grew by
    /// at most this much since it started (for when to [`Db::trim_cache`]).
    pub fn downloaded_bytes(&self) -> u64 {
        crate::cache::downloaded_total()
    }

    /// Delete cached package files not used for `max_age`.
    ///
    /// A package counts as used when this process accessed it (packages it
    /// has open are kept unless idle that long, and are closed when
    /// evicted; the next access reopens and downloads again) or, for files
    /// this process never opened, when the file was last written (opening a
    /// package rewrites its header, so the modification time is the last
    /// time any process opened it). Empty directories left behind are
    /// removed. Only `.apkg` files below `<path>/<db name>/` are touched.
    pub fn clean_cache(&self, max_age: std::time::Duration) -> Result<crate::cache::CacheCleanup> {
        use crate::cache;
        let cutoff = std::time::SystemTime::now()
            .checked_sub(max_age)
            .unwrap_or(std::time::UNIX_EPOCH);
        let root = self.shared.cfg.path.join(&self.shared.cfg.name);
        let mut out = cache::CacheCleanup::default();

        let instances = self.instances();
        for p in &instances {
            match p.evict_if_idle(cutoff)? {
                crate::package::Evict::Removed(freed) => {
                    out.removed += 1;
                    out.freed += freed;
                }
                crate::package::Evict::Absent => {}
                crate::package::Evict::Kept => {
                    out.kept += 1;
                    out.kept_bytes +=
                        std::fs::metadata(p.local_path()).map_or(0, |m| cache::disk_usage(&m));
                }
            }
        }

        let mut files = Vec::new();
        cache::package_files(&root, &mut files)?;
        {
            // packages instantiated meanwhile must not lose their file (a
            // package released while idle had its file's time set to its
            // last use: it is judged by that)
            let live = self.instances();
            let known: std::collections::HashSet<&Path> =
                live.iter().map(|p| p.local_path()).collect();
            for f in files.iter().filter(|f| !known.contains(f.as_path())) {
                match cache::remove_if_older(f, cutoff) {
                    Ok(Ok(freed)) => {
                        out.removed += 1;
                        out.freed += freed;
                    }
                    Ok(Err(size)) => {
                        out.kept += 1;
                        out.kept_bytes += size;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        cache::prune_empty_dirs(&root)?;
        Ok(out)
    }

    /// Snapshot of the inode allocation, so a new process can take over a
    /// live mount and keep every inode number the kernel already knows.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn inode_state(&self) -> InodeState {
        let (slots, next) = self.shared.inodes.by_start();
        let packages = slots
            .into_values()
            .map(|s| (s.start, s.archos, s.hash))
            .collect();
        InodeState { next, packages }
    }

    /// Re-create the packages of `state` at their recorded inode numbers.
    /// Call before serving requests. Packages that can no longer be found
    /// are skipped (their inodes will report "not found"). Packages of an
    /// index get their inodes back at once, their objects are made on
    /// first use.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn restore_inodes(&self, state: &InodeState) -> Result<()> {
        self.reserve_inodes(state.next);
        // by start inode: the slots are added in order, as when allocated
        let mut packages = state.packages.clone();
        packages.sort_by_key(|&(start, _, _)| start);
        for (start, ao, hash) in packages {
            let sub = match self.sub(ao) {
                Ok(s) => s,
                Err(e) => {
                    crate::log!("apkgdb: restore: database {ao} unavailable: {e}");
                    continue;
                }
            };
            let store = sub.store.read();
            match store.get_by_hash(&hash) {
                Some(p) => {
                    let inodes = &self.shared.inodes;
                    let mut w = inodes.write.lock_or_recover();
                    if !w.by_hash.contains_key(&hash) {
                        let i = inodes.insert(
                            &mut w,
                            Slot {
                                start,
                                hash,
                                archos: ao,
                                count: p.inodes,
                                live: RwLock::new(Live {
                                    pkg: Weak::new(),
                                    keep: None,
                                    since: 0,
                                }),
                            },
                        );
                        store.set_hint(p, i);
                    }
                }
                None => {
                    // an unsigned image, if it is still the same file
                    self.scan_unsigned();
                    let p = self
                        .shared
                        .unsigned
                        .read()
                        .get(&ao)
                        .and_then(|m| m.values().find(|img| img.key == hash))
                        .map(|img| img.pkg.clone());
                    match p {
                        Some(p) => {
                            self.register(p, Some(start));
                        }
                        None => crate::log!(
                            "apkgdb: restore: package at inode {start} no longer exists"
                        ),
                    }
                }
            }
        }
        Ok(())
    }

    /// Start allocating inodes at `base` or above. Used when taking over a
    /// mount whose previous inode numbering is unknown, so stale kernel
    /// references cannot alias new packages.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn reserve_inodes(&self, base: u64) {
        let inodes = &self.shared.inodes;
        let _w = inodes.write.lock_or_recover();
        inodes.next.fetch_max(base, Ordering::Relaxed);
    }

    /// Inode number for a lookup result.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn lookup_ino(l: &Lookup) -> u64 {
        match l {
            Lookup::LdsoCache => LDSO_INO,
            Lookup::PackageLink(p) => p.start_ino(),
            Lookup::PackageRoot(p) => p.start_ino() + 1,
        }
    }

    /// Who owns inode `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node(&self, ino: u64) -> Result<Node> {
        match ino {
            ROOT_INO => return Ok(Node::Root),
            LDSO_INO => return Ok(Node::LdsoCache),
            _ => {}
        }
        // no shared lock: the slot's own, if the package is there
        let slot = self.shared.inodes.owner(ino).ok_or(Error::NotFound)?;
        let (start, local) = (slot.start, ino - slot.start);
        if local > u64::from(slot.count) {
            return Err(Error::NotFound);
        }
        let pkg = match slot.package() {
            Some(p) => p,
            None => self.revive(start, slot.hash, slot.archos)?,
        };
        Ok(if local == 0 {
            Node::PackageLink(pkg)
        } else {
            Node::InPackage(pkg, local as u32)
        })
    }

    /// The package owning inode `ino` and the package-local inode number
    /// (0 for the package's symlink), as the FUSE server resolves every
    /// request. For benchmarks and tools.
    #[doc(hidden)]
    pub fn inode_owner(&self, ino: u64) -> Option<(Arc<Package>, u32)> {
        match self.node(ino).ok()? {
            Node::PackageLink(p) => Some((p, 0)),
            Node::InPackage(p, local) => Some((p, local)),
            Node::Root | Node::LdsoCache => None,
        }
    }

    /// Total number of inodes handed out so far (for statfs).
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn inodes_allocated(&self) -> u64 {
        self.shared.inodes.next.load(Ordering::Relaxed)
    }
}

/// Inode allocation snapshot (see [`Db::inode_state`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(feature = "fuse"), allow(dead_code))]
pub(crate) struct InodeState {
    /// Next free inode.
    pub(crate) next: u64,
    /// (start inode, platform, package hash)
    pub(crate) packages: Vec<(u64, ArchOs, [u8; 32])>,
}

#[cfg_attr(not(feature = "fuse"), allow(dead_code))]
impl InodeState {
    /// Text encoding: a header line, then one line per package.
    pub fn encode(&self) -> String {
        let mut out = format!("apkg-inodes 1 {}\n", self.next);
        for (start, ao, hash) in &self.packages {
            let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
            out.push_str(&format!("{start} {ao} {hex}\n"));
        }
        out
    }

    /// Parse [`InodeState::encode`] output.
    pub fn decode(s: &str) -> Option<InodeState> {
        let mut lines = s.lines();
        let next = lines.next()?.strip_prefix("apkg-inodes 1 ")?.parse().ok()?;
        let mut packages = Vec::new();
        for l in lines {
            let mut f = l.split(' ');
            let start = f.next()?.parse().ok()?;
            let ao = ArchOs::parse(f.next()?)?;
            let hex = f.next()?;
            if hex.len() != 64 {
                return None;
            }
            let mut hash = [0u8; 32];
            for (i, b) in hash.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
            }
            packages.push((start, ao, hash));
        }
        Some(InodeState { next, packages })
    }
}

/// Seconds since the Unix epoch.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Set the modification time of the file at `path` to `t` if it is older.
fn touch_if_older(path: &Path, t: SystemTime) {
    let Ok(f) = std::fs::File::options().write(true).open(path) else {
        return;
    };
    if f.metadata().and_then(|m| m.modified()).is_ok_and(|m| m < t) {
        let _ = f.set_modified(t);
    }
}

/// A copy of `e` (errors are not `Clone`): same variant, kind, status and
/// message, returned again while a failed platform is not retried.
fn copy_error(e: &Error) -> Error {
    let io = |e: &std::io::Error| std::io::Error::new(e.kind(), e.to_string());
    match e {
        Error::Io(x) => Error::Io(io(x)),
        Error::NotFound => Error::NotFound,
        Error::Invalid(m) => Error::Invalid(m.clone()),
        Error::Integrity(m) => Error::Integrity(m.clone()),
        Error::Format(m) => Error::Format(m.clone()),
        Error::Unreachable { url, source } => Error::unreachable(url.clone(), io(source)),
        Error::Status { url, status } => Error::bad_status(url.clone(), *status),
        Error::Http(m) => Error::Http(m.clone()),
        Error::Squashfs(m) => Error::Squashfs(m.clone()),
        Error::Unsupported(m) => Error::Unsupported(m.clone()),
    }
}

fn local_path(base: &Path, name: &str, rel: &str) -> PathBuf {
    let mut p = base.join(name);
    for part in rel.split('/') {
        if part.is_empty() || part == "." || part == ".." {
            continue;
        }
        p.push(part);
    }
    p
}

impl SubDb {
    /// Platform of this database.
    pub fn archos(&self) -> ArchOs {
        self.archos
    }

    /// Version stamp, empty if never downloaded.
    pub fn version(&self) -> String {
        self.store.read().version.clone()
    }

    /// Number of packages.
    pub fn len(&self) -> usize {
        self.store.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When this database was last checked against the repository (see
    /// [`Db::last_checked`]).
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.store.read().last_checked()
    }

    /// Every package record of this database (metadata included).
    #[doc(hidden)]
    pub fn records(&self) -> Result<Vec<crate::apdb::PackageRecord>> {
        self.store.load().records()
    }

    /// Every pin of this database, all channels.
    #[doc(hidden)]
    pub fn all_pins(&self) -> Vec<crate::apdb::Pin> {
        self.store
            .read()
            .pins()
            .map(|(c, p, v)| crate::apdb::Pin {
                channel: c.into(),
                prefix: p.into(),
                version: v.into(),
            })
            .collect()
    }

    /// Pins of `channel` as (prefix, version).
    pub fn pins(&self, channel: &str) -> Vec<(String, String)> {
        self.store
            .read()
            .pins()
            .filter(|(c, _, _)| *c == channel)
            .map(|(_, p, v)| (p.to_string(), v.to_string()))
            .collect()
    }

    /// All package names in natural order.
    pub fn list(&self) -> Vec<String> {
        let mut v: Vec<String> = self.store.read().names().map(String::from).collect();
        crate::collate::natural_sort(&mut v);
        v
    }
}

/// Inode count of the squashfs image at `path` (from its superblock), and
/// the entries of its `/.ld.so.cache`, if it has one.
fn read_unsigned(path: &Path, full: &str) -> Result<(u32, Vec<ldcache::Entry>, Vec<UnsignedPath>)> {
    use crate::provides::{S_IFLNK, posix_mode};
    use crate::squash::{Image, ProvidedPath};
    let mut img = Image::open(path)?;
    let inodes = img.sq.superblock().inode_count;
    let ldso = match img.read_file("/.ld.so.cache") {
        Ok(Some(raw)) => ldcache::parse(&raw).unwrap_or_else(|e| {
            crate::log!("apkgdb: {}: bad /.ld.so.cache: {e}", path.display());
            Vec::new()
        }),
        _ => Vec::new(),
    };
    // `category.name.subcat.version….os.arch`
    let parts: Vec<&str> = full.split('.').collect();
    let provides = if parts.len() >= 5 {
        img.provides(parts[2], parts[parts.len() - 1])
    } else {
        Default::default()
    };
    let provides = provides
        .into_iter()
        .filter(|(p, _)| p.len() <= crate::provides::MAX_PATH)
        .map(|(path, p)| match p {
            ProvidedPath::Symlink(target) => UnsignedPath {
                path,
                mode: S_IFLNK | 0o777,
                size: target.len() as u64,
                target,
            },
            ProvidedPath::File { mode, size } => UnsignedPath {
                path,
                mode: posix_mode(mode.into()),
                size,
                target: String::new(),
            },
        })
        .collect();
    Ok((inodes, ldso, provides))
}

/// The package `name` (partial, not an exact full name) resolves to: the
/// latest matching version, or with a pin on `channel`, the latest of the
/// pinned version (the latest overall if none matches, `warn`ing then).
fn resolve<'a>(
    store: &'a Store,
    channel: &str,
    name: &str,
    warn: bool,
) -> Option<&'a crate::store::StoredPackage> {
    if channel != LATEST_CHANNEL
        && let Some(pin) = store.pin(channel, name)
    {
        if let Some(p) = store.latest_with(name, Some(pin)) {
            return Some(p);
        }
        if warn {
            crate::log!(
                "apkgdb: warning: pinned version {pin:?} for {name:?} not found, falling back to latest"
            );
        }
    }
    store.latest_with_prefix(name)
}

/// The version each name without version resolves to (see `resolve`;
/// the newest unsigned image of the name first), remembered for the
/// length of one query.
struct Current<'a> {
    store: &'a Store,
    channel: &'a str,
    /// The unsigned images of the platform queried, by full name.
    unsigned: Vec<(&'a str, &'a UnsignedImage)>,
    /// Name without version → its newest unsigned image.
    newest_unsigned: HashMap<&'a str, &'a str>,
    seen: HashMap<&'a str, Option<&'a str>>,
}

impl<'a> Current<'a> {
    fn new(
        store: &'a Store,
        channel: &'a str,
        unsigned: Option<&'a BTreeMap<String, Arc<UnsignedImage>>>,
    ) -> Self {
        let unsigned: Vec<(&str, &UnsignedImage)> = unsigned
            .into_iter()
            .flatten()
            .map(|(n, img)| (n.as_str(), &**img))
            .collect();
        let mut newest_unsigned: HashMap<&str, &str> = HashMap::new();
        for &(n, _) in &unsigned {
            let e = newest_unsigned.entry(unversioned(n)).or_insert(n);
            if cmp_collated(n, e).is_gt() {
                *e = n;
            }
        }
        Current {
            store,
            channel,
            unsigned,
            newest_unsigned,
            seen: HashMap::new(),
        }
    }

    /// The full name `base` resolves to.
    fn of(&mut self, base: &'a str) -> Option<&'a str> {
        if let Some(&n) = self.newest_unsigned.get(base) {
            return Some(n);
        }
        let (store, channel) = (self.store, self.channel);
        *self
            .seen
            .entry(base)
            .or_insert_with(|| resolve(store, channel, base, false).map(|p| p.name.as_str()))
    }

    /// Every provider of `path`: the database's (from its index `t`),
    /// except packages an unsigned image of the same full name replaces,
    /// and the unsigned images'.
    fn candidates(&self, t: Option<&'a crate::provides::Table>, path: &str) -> Vec<Candidate<'a>> {
        let mut out = Vec::new();
        if let Some(t) = t
            && let Some(i) = t.find(path)
        {
            for e in t.entries(i) {
                if let Some(p) = self.store.package_at(e.rec)
                    && !self.unsigned.iter().any(|&(n, _)| n == p.name)
                {
                    out.push(Candidate {
                        name: &p.name,
                        mode: e.mode,
                        size: e.size,
                        target: e.target,
                    });
                }
            }
        }
        for &(name, img) in &self.unsigned {
            if let Some(u) = img.find(path) {
                out.push(Candidate {
                    name,
                    mode: u.mode,
                    size: u.size,
                    target: &u.target,
                });
            }
        }
        out
    }
}

/// One package that provides a path, signed or unsigned.
struct Candidate<'a> {
    /// Full name of the package.
    name: &'a str,
    mode: u32,
    size: u64,
    target: &'a str,
}

/// Order the providers of `path` (see [`Db::provided`]).
fn choose<'a>(
    current: &mut Current<'a>,
    path: &str,
    cands: Vec<Candidate<'a>>,
) -> Vec<crate::Provided> {
    // name without version → its providers
    let mut groups: BTreeMap<&str, Vec<Candidate<'a>>> = BTreeMap::new();
    for c in cands {
        groups.entry(unversioned(c.name)).or_default().push(c);
    }
    let mut out: Vec<(bool, &str, crate::Provided)> = groups
        .into_iter()
        .filter_map(|(base, cands)| {
            let cur = current.of(base);
            let found = cur.and_then(|r| cands.iter().find(|c| c.name == r));
            let (c, is_current) = match found {
                Some(c) => (c, true),
                None => (
                    cands.iter().max_by(|a, b| cmp_collated(a.name, b.name))?,
                    false,
                ),
            };
            Some((
                is_current,
                base,
                crate::Provided {
                    path: path.to_string(),
                    package: c.name.to_string(),
                    mode: c.mode,
                    size: c.size,
                    symlink: (!c.target.is_empty()).then(|| c.target.to_string()),
                    current: is_current,
                },
            ))
        })
        .collect();
    out.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| crate::collate::natural_cmp(a.1, b.1))
    });
    out.into_iter().map(|(_, _, p)| p).collect()
}

/// A full package name without version, os and arch: its first three
/// parts (`category.name.subcat`).
fn unversioned(full: &str) -> &str {
    match full.match_indices('.').nth(2) {
        Some((i, _)) => &full[..i],
        None => full,
    }
}

/// One entry per (soname, flags), so 32-bit and 64-bit libraries of the same
/// name both stay. Among the candidates for one, the newest package wins:
/// targets are compared in version order (`…lz4.libs.1.11.1…` over
/// `…lz4.libs.1.9.4…`), not byte order. `extra` (other platforms' libraries,
/// [`Config::ldso_extra`]) only fills what `signed` doesn't have. A library
/// from an unsigned image overrides every signed one.
fn newest_libs<'a>(
    signed: impl Iterator<Item = &'a ldcache::Entry>,
    extra: impl Iterator<Item = &'a ldcache::Entry>,
    unsigned: impl Iterator<Item = &'a ldcache::Entry>,
) -> BTreeMap<(&'a str, i32), &'a ldcache::Entry> {
    fn pick<'a>(
        map: &mut BTreeMap<(&'a str, i32), &'a ldcache::Entry>,
        entries: impl Iterator<Item = &'a ldcache::Entry>,
    ) {
        for e in entries {
            map.entry((e.key.as_str(), e.flags))
                .and_modify(|old| {
                    if crate::collate::natural_cmp(&e.value, &old.value).is_gt() {
                        *old = e;
                    }
                })
                .or_insert(e);
        }
    }
    let mut libs = BTreeMap::new();
    pick(&mut libs, signed);
    let mut more = BTreeMap::new();
    pick(&mut more, extra);
    for (k, v) in more {
        libs.entry(k).or_insert(v);
    }
    let mut over = BTreeMap::new();
    pick(&mut over, unsigned);
    libs.extend(over);
    libs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The platform the test databases are for.
    const H: ArchOs = ArchOs {
        os: Os::Linux,
        arch: Arch::Amd64,
    };
    use crate::osarch::{Arch, Os};

    /// A database whose index holds these packages, each providing
    /// (path, Go mode, size) entries, with pins; opened offline.
    /// A package's full name and what it provides: (path, Go mode, size).
    type ProvPkg<'a> = (&'a str, &'a [(&'a str, u64, u64)]);

    /// A repository with nothing in it: every request is a 404.
    struct Empty;
    impl Fetcher for Empty {
        fn get(&self, _url: &str, _range: Option<(u64, u64)>) -> Result<http::Response> {
            Ok(http::Response::new(404, Vec::new()))
        }
    }

    fn provides_db(name: &str, pkgs: &[ProvPkg<'_>], pins: &[(&str, &str)]) -> Db {
        provides_db_with(name, pkgs, pins, Empty)
    }

    fn provides_db_with(
        name: &str,
        pkgs: &[ProvPkg<'_>],
        pins: &[(&str, &str)],
        fetcher: impl Fetcher + 'static,
    ) -> Db {
        provides_db_cfg(name, pkgs, pins, fetcher, |_| {})
    }

    /// The directory of the test database `name`.
    fn test_dir(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("apkg-prov-{name}-{}", std::process::id()))
    }

    fn provides_db_cfg(
        name: &str,
        pkgs: &[ProvPkg<'_>],
        pins: &[(&str, &str)],
        fetcher: impl Fetcher + 'static,
        tweak: impl FnOnce(&mut Config),
    ) -> Db {
        use crate::apdb::{PackageRecord, Pin};
        let dir = test_dir(name);
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = Config::new("main", &dir).with_fetcher(fetcher);
        cfg.archos = H;
        cfg.channel = "stable".into();
        tweak(&mut cfg);
        let recs = pkgs
            .iter()
            .enumerate()
            .map(|(i, (full, prov))| {
                let p: Vec<String> = prov
                    .iter()
                    .map(|(path, mode, size)| {
                        format!("\"{path}\":{{\"mode\":{mode},\"size\":{size}}}")
                    })
                    .collect();
                PackageRecord {
                    hash: [i as u8 + 1; 32],
                    size: 100,
                    inodes: 3,
                    name: full.to_string(),
                    path: format!("x/{full}.apkg"),
                    header: vec![1],
                    sig: vec![2],
                    meta: format!(
                        "{{\"full_name\":\"{full}\",\"provides\":{{{}}}}}",
                        p.join(",")
                    )
                    .into_bytes(),
                }
            })
            .collect();
        let pins = pins
            .iter()
            .map(|(prefix, v)| Pin {
                channel: "stable".into(),
                prefix: prefix.to_string(),
                version: v.to_string(),
            })
            .collect();
        let mut st = Store::load(dir.join("main.linux.amd64.apkgdb"));
        st.merge_and_save("20260101000000", recs, PinUpdate::Replace(pins))
            .unwrap();
        Db::open(cfg).unwrap()
    }

    fn sample_db(name: &str) -> Db {
        const X: u64 = 0o755;
        const L: u64 = (1 << 27) | 0o777;
        provides_db(
            name,
            &[
                (
                    "dev-lang.python.core.3.12.8.linux.amd64",
                    &[("bin/python3", X, 100), ("bin/python3.12", X, 100)],
                ),
                (
                    "dev-lang.python.core.3.13.1.linux.amd64",
                    &[("bin/python3", X, 200), ("bin/python3.13", X, 200)],
                ),
                (
                    "sys-apps.coreutils.core.9.2.linux.amd64",
                    &[("bin/ls", X, 92)],
                ),
                (
                    "sys-apps.coreutils.core.9.3.linux.amd64",
                    &[("bin/ls", X, 93)],
                ),
                (
                    "sys-apps.busybox.core.1.36.1.linux.amd64",
                    &[("bin/ls", L, 7)],
                ),
                (
                    "sys-apps.coreutils.doc.9.3.linux.amd64",
                    &[
                        ("man/man1/ls.1", 0o644, 1),
                        ("man/man1/cat.1", 0o644, 1),
                        ("man/man3/x.3", 0o644, 1),
                    ],
                ),
            ],
            &[("dev-lang.python.core", "3.12")],
        )
    }

    fn names(l: &[crate::Provided]) -> Vec<(&str, &str)> {
        l.iter()
            .map(|p| (p.path.as_str(), p.package.as_str()))
            .collect()
    }

    #[test]
    fn provided_follows_pins_and_falls_back() {
        let db = sample_db("pins");
        let py = db.provided(H, "bin/python3").unwrap();
        assert_eq!(
            names(&py),
            [("bin/python3", "dev-lang.python.core.3.12.8.linux.amd64")]
        );
        assert_eq!(
            (py[0].mode, py[0].size, py[0].current),
            (0o100755, 100, true)
        );
        // only in 3.13: the newest version that has it
        let p313 = db.provided(H, "bin/python3.13").unwrap();
        assert_eq!(
            names(&p313),
            [("bin/python3.13", "dev-lang.python.core.3.13.1.linux.amd64")]
        );
        assert!(!p313[0].current);
        db.set_channel(LATEST_CHANNEL);
        assert_eq!(
            db.provided(H, "bin/python3").unwrap()[0].package,
            "dev-lang.python.core.3.13.1.linux.amd64"
        );
        assert!(db.provided(H, "bin/nope").unwrap().is_empty());
        assert!(db.provided(H, "bin").unwrap().is_empty());
    }

    #[test]
    fn provided_lists_every_package_once() {
        let db = sample_db("conflict");
        let ls = db.provided(H, "bin/ls").unwrap();
        assert_eq!(
            names(&ls),
            [
                ("bin/ls", "sys-apps.busybox.core.1.36.1.linux.amd64"),
                ("bin/ls", "sys-apps.coreutils.core.9.3.linux.amd64"),
            ]
        );
        assert_eq!(ls[0].mode, 0o120777);
    }

    #[test]
    fn list_provided_prefixes_pages_and_collapses() {
        let db = sample_db("list");
        let paths = |l: Vec<crate::Provided>| l.into_iter().map(|p| p.path).collect::<Vec<_>>();
        assert_eq!(
            paths(db.list_provided(H, "man/man1/", "", false, 100).unwrap()),
            ["man/man1/cat.1", "man/man1/ls.1"]
        );
        assert_eq!(
            paths(db.list_provided(H, "man/man1/c", "", false, 100).unwrap()),
            ["man/man1/cat.1"]
        );
        assert_eq!(
            paths(db.list_provided(H, "man/", "", true, 100).unwrap()),
            ["man/man1/", "man/man3/"]
        );
        assert_eq!(
            paths(db.list_provided(H, "man/", "man/man1/", true, 100).unwrap()),
            ["man/man3/"]
        );
        assert_eq!(
            paths(db.list_provided(H, "", "", true, 100).unwrap()),
            ["bin/", "man/"]
        );
        assert_eq!(
            paths(db.list_provided(H, "bin/", "", false, 2).unwrap()),
            ["bin/ls", "bin/python3"]
        );
        assert_eq!(
            paths(
                db.list_provided(H, "bin/", "bin/python3", false, 100)
                    .unwrap()
            ),
            ["bin/python3.12", "bin/python3.13"]
        );
        let l = db.list_provided(H, "bin/python3", "", false, 100).unwrap();
        assert_eq!(l[0].package, "dev-lang.python.core.3.12.8.linux.amd64");
        let d = &db.list_provided(H, "man", "", true, 100).unwrap()[0];
        assert_eq!(
            (d.path.as_str(), d.package.as_str(), d.mode),
            ("man/", "", 0o040755)
        );
    }

    #[test]
    fn queries_are_scoped_by_platform() {
        use crate::provides::{IOC_LIST, IOC_PACKAGES, IOC_PROVIDES, parse_reply, request, serve};
        let db = sample_db("platform");
        let ask = |nr, query: &str, platform: &str| {
            serve(
                &db,
                nr,
                &request(0, query, "", platform, 4096).unwrap(),
                4096,
            )
        };
        // the host's platform, named or not
        let named = ask(IOC_PROVIDES, "bin/ls", "linux.amd64").unwrap();
        assert_eq!(named, ask(IOC_PROVIDES, "bin/ls", "").unwrap());
        assert_eq!(parse_reply(&named).unwrap().0.len(), 2);
        // not a platform
        assert_eq!(ask(IOC_PROVIDES, "bin/ls", "linux.vax"), Err(22));
        assert_eq!(ask(IOC_LIST, "", "amd64"), Err(22));
        // a platform the repository has no database for: loading it fails
        for nr in [IOC_PROVIDES, IOC_LIST, IOC_PACKAGES] {
            assert_eq!(ask(nr, "bin/ls", "linux.arm64"), Err(6), "request {nr}");
        }
        assert_eq!(db.databases().len(), 1);
    }

    #[test]
    fn status_is_answered() {
        use crate::provides::{IOC_STATUS, parse_status, request, serve};
        let db = sample_db("status");
        let st = db.status();
        let keys: Vec<&str> = st.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            keys,
            [
                "version",
                "build",
                "platform",
                "database",
                "channel",
                "prefix",
                "repository",
                "cache_mem_used",
                "cache_mem_budget"
            ]
        );
        assert_eq!(st[0].1, crate::VERSION);
        assert_eq!(st[2].1, "linux.amd64");
        assert_eq!(st[4].1, "stable");
        assert_eq!(st[6].1, "reachable");
        let req = request(0, "", "", "", 1024).unwrap();
        let got = parse_status(&serve(&db, IOC_STATUS, &req, 1024).unwrap()).unwrap();
        let want: Vec<(String, String)> = st.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        assert_eq!(got, want);
        db.set_offline(true);
        assert_eq!(db.status()[6].1, "offline");
    }

    #[test]
    fn databases_are_listed() {
        use crate::provides::{IOC_DATABASES, parse_databases, request, serve};
        let db = sample_db("databases");
        let d = db.databases();
        assert_eq!(d.len(), 1);
        assert_eq!(
            (
                d[0].name.as_str(),
                d[0].archos.to_string(),
                d[0].version.as_str(),
                d[0].packages,
                d[0].primary
            ),
            ("main", "linux.amd64".to_string(), "20260101000000", 6, true)
        );
        let req = request(0, "", "", "", 256).unwrap();
        let (got, more) = parse_databases(&serve(&db, IOC_DATABASES, &req, 256).unwrap()).unwrap();
        assert_eq!((got, more), (d, false));
        // resumed past the last one: nothing more
        let req = request(0, "", "linux.amd64", "", 256).unwrap();
        let (got, _) = parse_databases(&serve(&db, IOC_DATABASES, &req, 256).unwrap()).unwrap();
        assert!(got.is_empty());
    }

    #[test]
    fn list_packages_current_or_all() {
        use crate::provides::{IOC_PACKAGES, PACKAGES_ALL, parse_packages, request, serve};
        let db = sample_db("packages");
        let names = |l: Vec<crate::provides::PackageInfo>| {
            l.into_iter().map(|p| p.name).collect::<Vec<_>>()
        };
        // pinned to 3.12: that one is current
        assert_eq!(
            names(db.list_packages(H, "", "", false, 100).unwrap()),
            [
                "dev-lang.python.core.3.12.8.linux.amd64",
                "sys-apps.busybox.core.1.36.1.linux.amd64",
                "sys-apps.coreutils.core.9.3.linux.amd64",
                "sys-apps.coreutils.doc.9.3.linux.amd64",
            ]
        );
        let all = db.list_packages(H, "", "", true, 100).unwrap();
        assert_eq!(all.len(), 6);
        let py: Vec<_> = all
            .iter()
            .filter(|p| p.base == "dev-lang.python.core")
            .collect();
        assert_eq!(
            py.iter()
                .map(|p| (p.name.as_str(), p.current))
                .collect::<Vec<_>>(),
            [
                ("dev-lang.python.core.3.12.8.linux.amd64", true),
                ("dev-lang.python.core.3.13.1.linux.amd64", false)
            ]
        );
        assert_eq!(
            names(
                db.list_packages(H, "sys-apps.coreutils.", "", true, 100)
                    .unwrap()
            ),
            [
                "sys-apps.coreutils.core.9.2.linux.amd64",
                "sys-apps.coreutils.core.9.3.linux.amd64",
                "sys-apps.coreutils.doc.9.3.linux.amd64",
            ]
        );
        // paged, in version order
        assert_eq!(
            names(
                db.list_packages(
                    H,
                    "sys-apps.",
                    "sys-apps.coreutils.core.9.2.linux.amd64",
                    true,
                    1
                )
                .unwrap()
            ),
            ["sys-apps.coreutils.core.9.3.linux.amd64"]
        );
        // through the ioctl, with a buffer for one entry at a time
        let mut got = Vec::new();
        let mut after = String::new();
        loop {
            let req = request(PACKAGES_ALL, "", &after, "", 112).unwrap();
            let (page, more) =
                parse_packages(&serve(&db, IOC_PACKAGES, &req, 112).unwrap()).unwrap();
            after = page.last().unwrap().name.clone();
            got.extend(page);
            if !more {
                break;
            }
        }
        assert_eq!(got, all);
    }

    #[test]
    fn provides_ioctl_pages_through_a_small_buffer() {
        use crate::provides::{IOC_LIST, IOC_PROVIDES, parse_reply, request, serve};
        let db = sample_db("ioctl");
        let cap = 160; // two short entries at most
        let mut all = Vec::new();
        let mut after = String::new();
        loop {
            let req = request(0, "", &after, "", cap).unwrap();
            let reply = serve(&db, IOC_LIST, &req, cap).unwrap();
            assert!(reply.len() <= cap);
            let (page, more) = parse_reply(&reply).unwrap();
            assert!(!page.is_empty());
            after = page.last().unwrap().path.clone();
            all.extend(page);
            if !more {
                break;
            }
        }
        assert_eq!(all.len(), 7);
        let req = request(0, "bin/ls", "", "", 4096).unwrap();
        let (ls, more) = parse_reply(&serve(&db, IOC_PROVIDES, &req, 4096).unwrap()).unwrap();
        assert_eq!((ls.len(), more), (2, false));
        assert_eq!(
            serve(
                &db,
                IOC_PROVIDES,
                &request(0, "bin/nope", "", "", 64).unwrap(),
                64
            ),
            Err(2)
        );
        assert_eq!(serve(&db, 9, &req, 4096), Err(25));
        assert_eq!(serve(&db, IOC_PROVIDES, &[0; 4], 64), Err(22));
        // the public entry point, from the request number
        use crate::provides::{handle_ioctl, ioc};
        let r = handle_ioctl(&db, ioc(IOC_PROVIDES, 4096), &req, 4096).unwrap();
        assert_eq!(parse_reply(&r).unwrap().0.len(), 2);
        // another type, or not read-write: not ours
        assert_eq!(
            handle_ioctl(&db, ioc(IOC_PROVIDES, 4096) ^ (1 << 8), &req, 4096),
            Err(25)
        );
        assert_eq!(
            handle_ioctl(&db, ioc(IOC_PROVIDES, 4096) & !(1 << 30), &req, 4096),
            Err(25)
        );
    }

    fn lib(key: &str, flags: i32, pkg: &str) -> ldcache::Entry {
        ldcache::Entry {
            flags,
            key: key.into(),
            value: format!("/pkg/main/{pkg}/lib64/{key}"),
            os_version: 0,
            hwcap: 0,
        }
    }

    fn picked(signed: &[ldcache::Entry], unsigned: &[ldcache::Entry]) -> Vec<String> {
        newest_libs(signed.iter(), [].iter(), unsigned.iter())
            .into_values()
            .map(|e| e.value.clone())
            .collect()
    }

    #[test]
    fn ldso_keeps_the_newest_version() {
        // byte order would pick the first of each pair
        for (old, new) in [
            ("app-arch.lz4.libs.1.9.4", "app-arch.lz4.libs.1.11.1"),
            (
                "dev-libs.libxml2.libs.2.9.14",
                "dev-libs.libxml2.libs.2.12.5",
            ),
            (
                "media-video.ffmpeg.libs.7.1",
                "media-video.ffmpeg.libs.7.1.6",
            ),
            ("x11-libs.libX11.libs.1.8.7", "x11-libs.libX11.libs.1.8.10"),
        ] {
            let old = format!("{old}.linux.amd64");
            let new = format!("{new}.linux.amd64");
            let want = vec![format!("/pkg/main/{new}/lib64/liba.so.1")];
            let a = [lib("liba.so.1", 0x303, &old), lib("liba.so.1", 0x303, &new)];
            assert_eq!(picked(&a, &[]), want);
            let b = [lib("liba.so.1", 0x303, &new), lib("liba.so.1", 0x303, &old)];
            assert_eq!(picked(&b, &[]), want);
        }
    }

    #[test]
    fn ldso_extra_platforms_fill_in() {
        let host = [lib(
            "libz.so.1",
            0x303,
            "sys-libs.zlib.libs.1.3.1.linux.amd64",
        )];
        let i386 = [
            lib("libz.so.1", 0x003, "sys-libs.zlib.libs.1.3.1.linux.386"),
            lib("libfoo.so.2", 0x003, "x.foo.libs.2.linux.386"),
            // an amd64 package's own 32-bit library would win over it
            lib("libbar.so.1", 0x003, "x.bar.libs.9.linux.386"),
        ];
        let host32 = [
            host[0].clone(),
            lib("libbar.so.1", 0x003, "x.bar.libs.1.linux.amd64"),
        ];
        let got: Vec<String> = newest_libs(host32.iter(), i386.iter(), [].iter())
            .into_values()
            .map(|e| e.value.clone())
            .collect();
        assert_eq!(got.len(), 4);
        assert!(
            got.contains(
                &"/pkg/main/sys-libs.zlib.libs.1.3.1.linux.386/lib64/libz.so.1".to_string()
            )
        );
        assert!(got.contains(&"/pkg/main/x.bar.libs.1.linux.amd64/lib64/libbar.so.1".to_string()));
        assert!(!got.iter().any(|v| v.contains("x.bar.libs.9")));
    }

    #[test]
    fn ldso_keeps_each_flavor_and_unsigned_wins() {
        let signed = [
            lib("libz.so.1", 0x303, "sys-libs.zlib.libs.1.3.1.linux.amd64"),
            lib("libz.so.1", 0x003, "sys-libs.zlib.libs.1.3.1.linux.386"),
        ];
        assert_eq!(picked(&signed, &[]).len(), 2);
        // an older unsigned image still overrides
        let unsigned = [lib(
            "libz.so.1",
            0x303,
            "sys-libs.zlib.libs.1.2.linux.amd64",
        )];
        let got = picked(&signed, &unsigned);
        assert!(
            got.contains(
                &"/pkg/main/sys-libs.zlib.libs.1.2.linux.amd64/lib64/libz.so.1".to_string()
            )
        );
        assert!(
            got.contains(
                &"/pkg/main/sys-libs.zlib.libs.1.3.1.linux.386/lib64/libz.so.1".to_string()
            )
        );
        assert_eq!(got.len(), 2);
    }

    #[test]
    fn a_missing_platform_is_not_asked_again() {
        use crate::provides::{IOC_PROVIDES, request, serve};
        use std::sync::atomic::AtomicUsize;
        /// 404 for everything, counting the requests about darwin.arm64,
        /// slowly enough for concurrent lookups to overlap.
        struct Counting(Arc<AtomicUsize>);
        impl Fetcher for Counting {
            fn get(&self, url: &str, _range: Option<(u64, u64)>) -> Result<http::Response> {
                if url.contains("/darwin/arm64/") {
                    self.0.fetch_add(1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                }
                Ok(http::Response::new(404, Vec::new()))
            }
        }
        let asked = Arc::new(AtomicUsize::new(0));
        let db = provides_db_with(
            "missing",
            &[("a.b.core.1.linux.amd64", &[])],
            &[],
            Counting(asked.clone()),
        );
        let name = "a.b.core.darwin.arm64";
        // concurrent first lookups: one request
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    let e = db.lookup(name).unwrap_err();
                    assert_eq!(e.status_code(), Some(404), "{e}");
                });
            }
        });
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // later lookups and queries get the same answer without asking
        for _ in 0..100 {
            assert_eq!(db.lookup(name).unwrap_err().status_code(), Some(404));
        }
        let darwin = ArchOs::parse("darwin.arm64").unwrap();
        assert!(db.provided(darwin, "bin/ls").is_err());
        let req = request(0, "bin/ls", "", "darwin.arm64", 256).unwrap();
        assert_eq!(serve(&db, IOC_PROVIDES, &req, 256), Err(6));
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        assert_eq!(db.databases().len(), 1);
        // the host's database is not affected
        assert!(db.lookup("a.b.core").is_ok());
        // an update tries again
        let _ = db.update();
        assert!(db.lookup(name).is_err());
        assert_eq!(asked.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn idle_packages_are_released_and_come_back_with_their_inodes() {
        let db = sample_db("release");
        let held = db.find("sys-apps.coreutils.core.9.2.linux.amd64").unwrap();
        let held_ino = held.start_ino();
        let py_ino = db.find("dev-lang.python.core").unwrap().start_ino();
        let state = db.inode_state();
        let allocated = db.inodes_allocated();
        assert_eq!(db.instances().len(), 2);
        // not idle for an hour yet
        db.unload_idle(Duration::from_secs(3600));
        assert_eq!(db.instances().len(), 2);
        // idle: released, except the one still held
        db.unload_idle(Duration::ZERO);
        let live = db.instances();
        assert_eq!(live.len(), 1);
        assert!(Arc::ptr_eq(&live[0], &held));
        drop(live);
        // made again on use, with the same inodes
        match db.node(py_ino + 1).unwrap() {
            Node::InPackage(p, 1) => {
                assert_eq!(p.name(), "dev-lang.python.core.3.12.8.linux.amd64");
                assert_eq!(p.start_ino(), py_ino);
            }
            n => panic!("{n:?}"),
        }
        assert!(
            matches!(db.node(held_ino).unwrap(), Node::PackageLink(p) if Arc::ptr_eq(&p, &held))
        );
        assert_eq!(db.find("dev-lang.python.core").unwrap().start_ino(), py_ino);
        assert_eq!(db.inode_state(), state);
        assert_eq!(db.inodes_allocated(), allocated);
        // past the last package: nothing
        assert!(db.node(allocated).is_err());
        // a graceful restart gets every range back, packages made on use
        let db2 = sample_db("release2");
        db2.restore_inodes(&state).unwrap();
        assert_eq!(db2.inode_state(), state);
        assert!(db2.instances().is_empty());
        assert_eq!(
            db2.find("dev-lang.python.core").unwrap().start_ino(),
            py_ino
        );
        let p = db2.find("sys-apps.coreutils.core.9.2.linux.amd64").unwrap();
        assert_eq!(p.start_ino(), held_ino);
        assert_eq!(db2.inodes_allocated(), allocated);
    }

    /// Version `v` of the test package `app-misc.race.core`.
    fn race_record(v: u32) -> crate::apdb::PackageRecord {
        let name = format!("app-misc.race.core.1.{v}.linux.amd64");
        let mut hash = [0xa5; 32];
        hash[..4].copy_from_slice(&v.to_be_bytes());
        crate::apdb::PackageRecord {
            hash,
            size: 100,
            inodes: 3,
            path: format!("x/{name}.apkg"),
            meta: format!("{{\"full_name\":\"{name}\"}}").into_bytes(),
            name,
            header: vec![1],
            sig: vec![2],
        }
    }

    /// Apply version `v` of `app-misc.race.core` to the primary database,
    /// as a database update does.
    fn race_update(db: &Db, v: u32) {
        let sub = db.primary();
        let _g = sub.update_lock.lock_or_recover();
        let added = db
            .apply_update(
                &sub,
                &format!("2026010200{v:04}"),
                vec![race_record(v)],
                PinUpdate::Merge(Vec::new()),
            )
            .unwrap();
        assert_eq!(added, 1);
    }

    /// The package `name` resolves to, checked against what `node` says of
    /// its inodes; its start inode.
    fn checked_find(db: &Db, name: &str) -> (Arc<Package>, u64) {
        let p = db.find(name).unwrap();
        let start = p.start_ino();
        match db.node(start + 1).unwrap() {
            Node::InPackage(q, 1) => assert_eq!(q.name(), p.name()),
            n => panic!("{n:?}"),
        }
        match db.node(start).unwrap() {
            Node::PackageLink(q) => assert_eq!(q.start_ino(), start),
            n => panic!("{n:?}"),
        }
        (p, start)
    }

    #[test]
    fn lookups_race_updates_and_releases() {
        use std::sync::atomic::AtomicBool;
        const UPDATES: u32 = 40;
        let db = sample_db("race");
        let names = db.list();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    // inode numbers never change, the newest version
                    // never goes back
                    let mut seen: HashMap<String, u64> = HashMap::new();
                    let mut newest = 0;
                    while !stop.load(Ordering::Relaxed) {
                        for n in &names {
                            let (p, start) = checked_find(&db, n);
                            assert_eq!(*seen.entry(p.name().into()).or_insert(start), start);
                        }
                        if let Ok(p) = db.find("app-misc.race.core") {
                            let v: u32 = p.name().split('.').nth(4).unwrap().parse().unwrap();
                            assert!(v >= newest, "{v} after {newest}");
                            newest = v;
                            let (p, start) = checked_find(&db, p.name());
                            assert_eq!(*seen.entry(p.name().into()).or_insert(start), start);
                        }
                    }
                });
            }
            // packages released (and made again) all along
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    db.unload_idle(Duration::ZERO);
                    std::thread::yield_now();
                }
            });
            for v in 1..=UPDATES {
                race_update(&db, v);
                // seen by any lookup from now on, from any thread
                let want = format!("app-misc.race.core.1.{v}.linux.amd64");
                assert_eq!(db.find("app-misc.race.core").unwrap().name(), want);
                let other = s.spawn(|| db.find("app-misc.race.core").unwrap().name().to_string());
                assert_eq!(other.join().unwrap(), want);
                checked_find(&db, &want);
            }
            stop.store(true, Ordering::Relaxed);
        });
        // every package keeps its range, one each
        let state = db.inode_state();
        assert_eq!(state.packages.len(), names.len() + UPDATES as usize);
        for &(start, _, hash) in &state.packages {
            match db.node(start).unwrap() {
                Node::PackageLink(p) => assert_eq!(*p.hash(), hash),
                n => panic!("{n:?}"),
            }
        }
        // older versions stay reachable by full name
        checked_find(&db, "app-misc.race.core.1.1.linux.amd64");
    }

    #[test]
    fn concurrent_first_lookups_share_one_instance() {
        let db = sample_db("first");
        for v in 1..=50 {
            race_update(&db, v);
        }
        let names = db.list();
        for round in 0..3 {
            // (released between rounds: made again, same inodes)
            let found: Vec<Vec<(Arc<Package>, u64)>> = std::thread::scope(|s| {
                let handles: Vec<_> = (0..8)
                    .map(|k| {
                        let (db, names) = (&db, &names);
                        s.spawn(move || {
                            // each thread in its own order
                            let mut order: Vec<&String> = names.iter().collect();
                            order.rotate_left(k * 7 % names.len());
                            let mut got: Vec<_> =
                                order.iter().map(|n| checked_find(db, n)).collect();
                            got.sort_by(|a, b| a.0.name().cmp(b.0.name()));
                            got
                        })
                    })
                    .collect();
                handles.into_iter().map(|h| h.join().unwrap()).collect()
            });
            for f in &found[1..] {
                for (a, b) in f.iter().zip(&found[0]) {
                    assert!(Arc::ptr_eq(&a.0, &b.0), "round {round}: {}", a.0.name());
                    assert_eq!(a.1, b.1);
                }
            }
            let starts: std::collections::BTreeSet<u64> = found[0].iter().map(|f| f.1).collect();
            assert_eq!(starts.len(), names.len(), "one range per package");
            drop(found);
            db.unload_idle(Duration::ZERO);
            assert!(db.instances().is_empty());
        }
    }

    #[test]
    fn restored_ranges_below_allocated_ones_are_found() {
        let db = sample_db("order");
        let names = db.list();
        let mut want = Vec::new();
        for n in &names {
            want.push((n.clone(), db.find(n).unwrap().start_ino()));
        }
        let mut state = db.inode_state();
        // given in any order
        state.packages.reverse();
        let db2 = sample_db("order2");
        // a package allocated first, above every restored range
        db2.reserve_inodes(state.next + 100);
        let (_, late) = checked_find(&db2, &names[0]);
        assert_eq!(late, state.next + 100);
        db2.restore_inodes(&state).unwrap();
        assert!(db2.shared.inodes.has_extra.load(Ordering::Relaxed));
        // the restored ranges and the one allocated before
        for &(start, _, hash) in &state.packages {
            if hash == *db.find(&names[0]).unwrap().hash() {
                // the same package as the one allocated before: it keeps
                // the range it has
                assert!(db2.node(start).is_err());
                continue;
            }
            match db2.node(start + 1).unwrap() {
                Node::InPackage(p, 1) => {
                    assert_eq!(*p.hash(), hash);
                    assert_eq!(p.start_ino(), start);
                }
                n => panic!("{n:?}"),
            }
        }
        assert!(matches!(db2.node(late).unwrap(), Node::PackageLink(_)));
        // between the restored ranges and the late one: nothing
        assert!(db2.node(state.next + 50).is_err());
        // new ones come after everything
        race_update(&db2, 1);
        let (_, s) = checked_find(&db2, "app-misc.race.core");
        assert!(s > late);
        // and all of it is saved again, by start inode
        let again = db2.inode_state();
        let starts: Vec<u64> = again.packages.iter().map(|p| p.0).collect();
        assert!(starts.is_sorted());
        assert_eq!(starts.len(), names.len() + 1);
        assert_eq!(again.next, db2.inodes_allocated());
    }

    /// `list_packages` as it was written first: every package from
    /// `after` on, checked one by one.
    fn list_packages_reference(
        db: &Db,
        prefix: &str,
        after: &str,
        all: bool,
        limit: usize,
    ) -> Vec<(String, bool)> {
        use crate::collate::collated_version;
        let sub = db.primary();
        let store = sub.store.read();
        let channel = db.channel();
        let after_key = collated_version(after);
        let mut out = Vec::new();
        for (_, p) in store.packages_from(std::ops::Bound::Unbounded) {
            if !after.is_empty() && collated_version(&p.name) <= after_key {
                continue;
            }
            if out.len() >= limit {
                break;
            }
            if !p.name.starts_with(prefix) {
                continue;
            }
            let base = unversioned(&p.name);
            let current = resolve(&store, &channel, base, false).is_some_and(|r| r.name == p.name);
            if all || current {
                out.push((p.name.clone(), current));
            }
        }
        out
    }

    #[test]
    fn list_packages_walks_only_what_matches() {
        let names = [
            "a.b.c.1.0.linux.amd64",
            "a.b.c.1.2.linux.amd64",
            "a.b.c.1.10.linux.amd64",
            "a.b.c.12.0.linux.amd64",
            "a.b.c.2.0.linux.amd64",
            "a.b.c-x.1.0.linux.amd64",
            "a.b.c1.3.0.linux.amd64",
            "a.b.cd.1.linux.amd64",
            "a.b.libs12.1.0.linux.amd64",
            "a.b.libs12.10.linux.amd64",
            "a.bb.c.0.1.linux.amd64",
            "p.q.r.007.linux.amd64",
            "p.q.r.7.1.linux.amd64",
            "p.q.r.7.linux.amd64",
            "x.y",
            "x.y.z",
            "x.y.z.1",
        ];
        let pkgs: Vec<ProvPkg<'_>> = names.iter().map(|n| (*n, &[][..])).collect();
        let db = provides_db(
            "walk",
            &pkgs,
            &[("a.b.c", "1.2"), ("a.b.cd", "9"), ("p.q.r", "7")],
        );
        let mut prefixes = vec![String::new(), "a.b.c.1".into(), "q".into(), "zz".into()];
        for n in names {
            for i in 0..=n.len() {
                prefixes.push(n[..i].to_string());
            }
        }
        prefixes.sort();
        prefixes.dedup();
        let afters = [
            "",
            "a.b.c.1.2.linux.amd64",
            "a.b.c.1.5",
            "a.b.c1",
            "p.q.r.7",
            "x",
        ];
        for channel in ["stable", LATEST_CHANNEL] {
            db.set_channel(channel);
            for prefix in &prefixes {
                for after in afters.iter().copied().chain(names) {
                    for all in [false, true] {
                        for limit in [1, 2, 100] {
                            let got: Vec<(String, bool)> = db
                                .list_packages(H, prefix, after, all, limit)
                                .unwrap()
                                .into_iter()
                                .map(|p| (p.name, p.current))
                                .collect();
                            let want = list_packages_reference(&db, prefix, after, all, limit);
                            assert_eq!(
                                got, want,
                                "{channel} prefix {prefix:?} after {after:?} all {all} limit {limit}"
                            );
                        }
                    }
                }
            }
        }
        // pins: 1.2 for a.b.c, 7 (the latest 7.*) for p.q.r, a missing one
        // falls back to the latest
        db.set_channel("stable");
        let current: Vec<String> = db
            .list_packages(H, "", "", false, 100)
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert!(current.contains(&"a.b.c.1.2.linux.amd64".to_string()));
        assert!(current.contains(&"p.q.r.7.1.linux.amd64".to_string()));
        assert!(current.contains(&"a.b.cd.1.linux.amd64".to_string()));
    }

    /// Write a squashfs image with one file at `path`.
    fn squashfs_image(path: &Path) {
        use fstool::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};
        let mut dev = fstool::block::FileBackend::create(path, 1 << 20).unwrap();
        let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
        let src = fstool::fs::FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(b"hi".to_vec())),
            len: 2,
        };
        sq.create_file(&mut dev, "/hello", src, EntryMeta::default(), Vec::new())
            .unwrap();
        sq.flush(&mut dev).unwrap();
    }

    #[test]
    fn unsigned_images_mix_with_signed_packages() {
        let udir = test_dir("mixed-unsigned");
        let _ = std::fs::remove_dir_all(&udir);
        std::fs::create_dir_all(&udir).unwrap();
        for n in ["t.app.core.1.5.linux.amd64", "t.new.core.1.linux.amd64"] {
            squashfs_image(&udir.join(format!("{n}.squashfs")));
        }
        let db = provides_db_cfg(
            "mixed",
            &[
                ("t.app.core.1.0.linux.amd64", &[]),
                ("t.app.core.2.0.linux.amd64", &[]),
                ("t.lib.libs.1.0.linux.amd64", &[]),
            ],
            &[],
            Empty,
            |cfg| cfg.unsigned = Some(udir.clone()),
        );
        let list = |after: &str, all, limit| {
            db.list_packages(H, "t.", after, all, limit)
                .unwrap()
                .into_iter()
                .map(|p| (p.name, p.current, p.unsigned))
                .collect::<Vec<_>>()
        };
        let s = |n: &str, current, unsigned| (format!("{n}.linux.amd64"), current, unsigned);
        assert_eq!(
            list("", false, 100),
            [
                s("t.app.core.1.5", true, true),
                s("t.lib.libs.1.0", true, false),
                s("t.new.core.1", true, true),
            ]
        );
        let all = [
            s("t.app.core.1.0", false, false),
            s("t.app.core.1.5", true, true),
            s("t.app.core.2.0", false, false),
            s("t.lib.libs.1.0", true, false),
            s("t.new.core.1", true, true),
        ];
        assert_eq!(list("", true, 100), all);
        // one at a time
        let mut got = Vec::new();
        let mut after = String::new();
        loop {
            let page = list(&after, true, 1);
            let Some(last) = page.last() else { break };
            after = last.0.clone();
            got.extend(page);
        }
        assert_eq!(got, all);
        // the unsigned image wins lookups, even older
        let p = db.find("t.app.core").unwrap();
        assert!(p.is_unsigned() && p.name() == "t.app.core.1.5.linux.amd64");
        assert_eq!(
            db.find("t.app.core.2.0.linux.amd64").unwrap().name(),
            "t.app.core.2.0.linux.amd64"
        );
        // released while idle, it comes back as the same instance
        let ino = p.start_ino();
        drop(p);
        db.unload_idle(Duration::ZERO);
        match db.node(ino).unwrap() {
            Node::PackageLink(p) => assert!(p.is_unsigned() && p.start_ino() == ino),
            n => panic!("{n:?}"),
        }
        assert_eq!(db.find("t.app.core").unwrap().start_ino(), ino);
        let _ = std::fs::remove_dir_all(&udir);
    }

    /// Write a squashfs image holding `entries`: (path, symlink target),
    /// a file when there is no target; parent directories are made.
    fn squashfs_tree(path: &Path, entries: &[(&str, Option<&str>)]) {
        use fstool::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};
        let mut dev = fstool::block::FileBackend::create(path, 1 << 20).unwrap();
        let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
        let x = EntryMeta {
            mode: 0o755,
            ..EntryMeta::default()
        };
        let l = EntryMeta {
            mode: 0o777,
            ..EntryMeta::default()
        };
        let mut dirs = std::collections::HashSet::new();
        for (p, target) in entries {
            let mut d = String::new();
            for part in p
                .trim_start_matches('/')
                .split('/')
                .rev()
                .skip(1)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                d = format!("{d}/{part}");
                if dirs.insert(d.clone()) {
                    sq.create_dir(&mut dev, &d, x, Vec::new()).unwrap();
                }
            }
            match target {
                Some(t) => sq.create_symlink(&mut dev, p, t, l, Vec::new()).unwrap(),
                None => {
                    let src = fstool::fs::FileSource::Reader {
                        reader: Box::new(std::io::Cursor::new(b"hi".to_vec())),
                        len: 2,
                    };
                    sq.create_file(&mut dev, p, src, x, Vec::new()).unwrap();
                }
            }
        }
        sq.flush(&mut dev).unwrap();
    }

    #[test]
    fn unsigned_images_provide_paths() {
        const X: u64 = 0o755;
        let udir = test_dir("provides-unsigned");
        let _ = std::fs::remove_dir_all(&udir);
        std::fs::create_dir_all(&udir).unwrap();
        squashfs_tree(
            &udir.join("t.app.core.1.5.linux.amd64.squashfs"),
            &[
                ("/bin/app", None),
                ("/bin/app2", Some("app")),
                // a target with a `/` is left out, like apkg-convert does
                ("/bin/env", Some("/usr/bin/env")),
                // not under a provided directory
                ("/hello", None),
            ],
        );
        squashfs_tree(
            &udir.join("t.new.core.1.linux.amd64.squashfs"),
            &[("/bin/new", None)],
        );
        // same name as a signed package: the unsigned one replaces it
        squashfs_tree(
            &udir.join("t.same.core.1.linux.amd64.squashfs"),
            &[("/bin/same2", None)],
        );
        let db = provides_db_cfg(
            "unsigned-provides",
            &[
                (
                    "t.app.core.1.0.linux.amd64",
                    &[("bin/app", X, 5), ("bin/old", X, 5)],
                ),
                ("t.app.core.2.0.linux.amd64", &[("bin/app", X, 6)]),
                ("t.other.core.1.linux.amd64", &[("bin/app", X, 7)]),
                ("t.same.core.1.linux.amd64", &[("bin/same", X, 7)]),
            ],
            &[],
            Empty,
            |cfg| cfg.unsigned = Some(udir.clone()),
        );
        let who = |l: Vec<crate::Provided>| -> Vec<(String, bool)> {
            l.into_iter().map(|p| (p.package, p.current)).collect()
        };
        let s = |n: &str, current| (format!("{n}.linux.amd64"), current);
        // the unsigned image is current for its name, even older
        let app = db.provided(H, "bin/app").unwrap();
        assert_eq!(
            who(app.clone()),
            [s("t.app.core.1.5", true), s("t.other.core.1", true)]
        );
        assert_eq!((app[0].mode, app[0].size), (0o100755, 2));
        // only an older signed version has it
        assert_eq!(
            who(db.provided(H, "bin/old").unwrap()),
            [s("t.app.core.1.0", false)]
        );
        let app2 = db.provided(H, "bin/app2").unwrap();
        assert_eq!(who(app2.clone()), [s("t.app.core.1.5", true)]);
        assert_eq!(
            (app2[0].mode, app2[0].size, app2[0].symlink.as_deref()),
            (0o120777, 3, Some("app"))
        );
        assert_eq!(
            who(db.provided(H, "bin/new").unwrap()),
            [s("t.new.core.1", true)]
        );
        assert_eq!(
            who(db.provided(H, "bin/same2").unwrap()),
            [s("t.same.core.1", true)]
        );
        for none in ["bin/env", "hello", "bin/same", "bin"] {
            assert!(db.provided(H, none).unwrap().is_empty(), "{none}");
        }
        // listings merge both
        let paths =
            |l: Vec<crate::Provided>| -> Vec<String> { l.into_iter().map(|p| p.path).collect() };
        let all = ["bin/app", "bin/app2", "bin/new", "bin/old", "bin/same2"];
        assert_eq!(
            paths(db.list_provided(H, "bin/", "", false, 100).unwrap()),
            all
        );
        let mut got = Vec::new();
        let mut after = String::new();
        loop {
            let page = paths(db.list_provided(H, "bin/", &after, false, 1).unwrap());
            let Some(last) = page.last() else { break };
            after = last.clone();
            got.extend(page);
        }
        assert_eq!(got, all);
        assert_eq!(
            paths(db.list_provided(H, "", "", true, 100).unwrap()),
            ["bin/"]
        );
        assert_eq!(
            paths(
                db.list_provided(H, "bin/app", "bin/app", false, 100)
                    .unwrap()
            ),
            ["bin/app2"]
        );
        let l = db.list_provided(H, "bin/app", "", false, 100).unwrap();
        assert_eq!(l[0].package, "t.app.core.1.5.linux.amd64");
        // other platforms see none of them
        let arm = ArchOs::new(Os::Linux, Arch::Arm64);
        if let Ok(l) = db.provided(arm, "bin/new") {
            assert!(l.is_empty());
        }
        let _ = std::fs::remove_dir_all(&udir);
    }

    /// Images added, rebuilt and removed are picked up by the watcher,
    /// with nothing asking the database.
    #[cfg(feature = "watch")]
    #[test]
    fn unsigned_images_are_watched() {
        let udir = test_dir("watched-unsigned");
        let _ = std::fs::remove_dir_all(&udir);
        std::fs::create_dir_all(&udir).unwrap();
        let db = provides_db_cfg("watched", &[], &[], Empty, |cfg| {
            cfg.unsigned = Some(udir.clone())
        });
        // what the database holds, without a scan on access
        let names = |db: &Db| -> Vec<(String, Vec<String>)> {
            let st = db.shared.unsigned.load();
            let mut v: Vec<_> = st
                .values()
                .flatten()
                .map(|(n, img)| {
                    (
                        n.clone(),
                        img.provides.iter().map(|p| p.path.clone()).collect(),
                    )
                })
                .collect();
            v.sort();
            v
        };
        let wait_for = |want: Vec<(String, Vec<String>)>| {
            let start = Instant::now();
            while names(&db) != want {
                assert!(
                    start.elapsed() < Duration::from_secs(20),
                    "{:?} != {want:?}",
                    names(&db)
                );
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        let full = "t.w.core.1.linux.amd64";
        let img = udir.join(format!("{full}.squashfs"));
        // written in place, as mksquashfs does
        squashfs_tree(&img, &[("/bin/one", None)]);
        wait_for(vec![(full.into(), vec!["bin/one".into()])]);
        // rebuilt: renamed over the old one
        let tmp = udir.join("tmp.part");
        squashfs_tree(&tmp, &[("/bin/one", None), ("/bin/two", None)]);
        std::fs::rename(&tmp, &img).unwrap();
        wait_for(vec![(
            full.into(),
            vec!["bin/one".into(), "bin/two".into()],
        )]);
        std::fs::remove_file(&img).unwrap();
        wait_for(vec![]);
        // the watcher ends with the database
        let weak = Arc::downgrade(&db.shared);
        drop(db);
        let start = Instant::now();
        while weak.strong_count() > 0 {
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = std::fs::remove_dir_all(&udir);
    }

    #[test]
    fn inode_state_roundtrip() {
        let st = InodeState {
            next: 4242,
            packages: vec![
                (1000, ArchOs::new(Os::Linux, Arch::Amd64), [0xab; 32]),
                (1011, ArchOs::new(Os::Linux, Arch::Arm64), [0x01; 32]),
            ],
        };
        assert_eq!(InodeState::decode(&st.encode()), Some(st));
        assert_eq!(InodeState::decode("garbage"), None);
        assert_eq!(
            InodeState::decode("apkg-inodes 1 5\n1000 linux.amd64 abcd\n"),
            None
        );
    }

    // ---- randomized robustness: what callers send ------------------------

    /// A database of 40 names in 1 to 4 versions each, providing paths
    /// under a few directories (some symlinks), with pins for some names.
    /// Returns it with its package names and provided paths.
    fn generated_db(name: &str, seed: u64) -> (Db, Vec<String>, Vec<String>) {
        use crate::provides::fuzz::Rng;
        const X: u64 = 0o755;
        const L: u64 = (1 << 27) | 0o777;
        let mut rng = Rng::new(seed);
        // full name, and what it provides: (path, Go mode, size)
        type Owned = (String, Vec<(String, u64, u64)>);
        let mut pkgs: Vec<Owned> = Vec::new();
        let mut pins: Vec<(String, String)> = Vec::new();
        for i in 0..40 {
            let base = format!(
                "{}.pkg{i}.{}",
                rng.pick(&["sys-libs", "dev-lang", "app-misc"]),
                rng.pick(&["core", "libs", "doc"])
            );
            let major = 1 + rng.below(12);
            for v in 0..1 + rng.below(4) {
                let full = format!("{base}.{major}.{}.linux.amd64", v * 3 + rng.below(3));
                let mut prov: Vec<(String, u64, u64)> = Vec::new();
                for _ in 0..rng.below(6) {
                    let dir =
                        rng.pick(&["bin/", "lib64/", "man/man1/", "man/man3/", "share/x/y/", ""]);
                    let path = format!("{dir}f{}", rng.below(30));
                    if prov.iter().all(|(p, ..)| *p != path) {
                        let mode = if rng.one_in(5) { L } else { X };
                        prov.push((path, mode, rng.next() % 1000));
                    }
                }
                pkgs.push((full, prov));
            }
            if rng.one_in(5) {
                pins.push((base, major.to_string()));
            }
        }
        let provs: Vec<Vec<(&str, u64, u64)>> = pkgs
            .iter()
            .map(|(_, p)| p.iter().map(|(s, m, z)| (s.as_str(), *m, *z)).collect())
            .collect();
        let list: Vec<ProvPkg<'_>> = pkgs
            .iter()
            .zip(&provs)
            .map(|((n, _), p)| (n.as_str(), p.as_slice()))
            .collect();
        let pin_refs: Vec<(&str, &str)> =
            pins.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let db = provides_db(name, &list, &pin_refs);
        let mut paths: Vec<String> = pkgs
            .iter()
            .flat_map(|(_, p)| p.iter().map(|(s, ..)| s.clone()))
            .collect();
        paths.sort();
        paths.dedup();
        (db, pkgs.into_iter().map(|(n, _)| n).collect(), paths)
    }

    /// The first `n` characters of `s`, `n` at random.
    fn random_cut(rng: &mut crate::provides::fuzz::Rng, s: &str) -> String {
        let n = rng.below(s.chars().count() + 1);
        s.chars().take(n).collect()
    }

    #[test]
    fn random_ioctls_answer_within_the_buffer() {
        use crate::provides::fuzz::Rng;
        use crate::provides::{
            IOC_DATABASES, IOC_LIST, IOC_PACKAGES, IOC_PROVIDES, IOC_STATUS, MAX_BUF, handle_ioctl,
            ioc, parse_databases, parse_packages, parse_reply, parse_status, request,
        };
        let (db, names, paths) = generated_db("fuzz-ioctl", 5);
        let mut rng = Rng::new(6);
        let start = Instant::now();
        let mut answered = [0usize; 8];
        for case in 0..20_000 {
            // 0, 6 and 7 are no apkg request
            let nr = rng.below(8) as u8;
            let text = |rng: &mut Rng| match rng.below(6) {
                0 => rng.pick(&paths).clone(),
                1 => {
                    let p = rng.pick(&paths).clone();
                    random_cut(rng, &p)
                }
                2 => {
                    let n = rng.pick(&names).clone();
                    random_cut(rng, &n)
                }
                3 => rng.string(30),
                4 if rng.one_in(20) => "a/".repeat(2049),
                _ => String::new(),
            };
            let query = text(&mut rng).replace('\0', "");
            let after = if rng.one_in(2) {
                String::new()
            } else {
                text(&mut rng).replace('\0', "")
            };
            let platform = *rng.pick(&[
                "",
                "",
                "linux.amd64",
                "linux.arm64",
                "any.any",
                "linux",
                "x.y",
                "darwin.riscv64",
                ".",
            ]);
            let need = 8 + query.len() + after.len() + platform.len() + 3;
            let size = rng.below(MAX_BUF + 1).max(need);
            let flags = rng.next() as u32 & 3;
            let mut input = request(flags, &query, &after, platform, size).unwrap();
            if rng.one_in(5) {
                rng.mutate(&mut input);
            }
            // as the kernel sends them (one size for both ways), or not
            let out_size = if rng.one_in(3) {
                input.len()
            } else {
                rng.below(MAX_BUF + 2_000)
            };
            let cmd = if rng.one_in(10) {
                rng.next() as u32
            } else {
                ioc(nr, input.len())
            };
            let t = Instant::now();
            let r = handle_ioctl(&db, cmd, &input, out_size);
            assert!(
                t.elapsed() < Duration::from_secs(1),
                "case {case}: slow ({:?})",
                t.elapsed()
            );
            match r {
                Ok(buf) => {
                    assert!(
                        buf.len() <= out_size.min(MAX_BUF),
                        "case {case}: {} bytes for {out_size}",
                        buf.len()
                    );
                    let nr = (cmd & 0xff) as u8;
                    let decoded = match nr {
                        IOC_PROVIDES | IOC_LIST => parse_reply(&buf).is_some(),
                        IOC_PACKAGES => parse_packages(&buf).is_some(),
                        IOC_DATABASES => parse_databases(&buf).is_some(),
                        IOC_STATUS => parse_status(&buf).is_some(),
                        _ => panic!("case {case}: request {nr} answered"),
                    };
                    assert!(decoded, "case {case}: reply does not decode");
                    answered[nr as usize] += 1;
                }
                Err(e) => assert!([2, 6, 22, 25, 34].contains(&e), "case {case}: errno {e}"),
            }
        }
        // every request was answered some of the time
        for nr in 1..=5 {
            assert!(answered[nr] > 20, "request {nr}: {answered:?}");
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn a_buffer_smaller_than_the_reply_header_gets_no_reply() {
        use crate::provides::{IOC_DATABASES, IOC_LIST, IOC_STATUS, request, serve};
        let db = sample_db("tiny-buffer");
        let req = request(0, "nothing/here", "", "", 64).unwrap();
        // an empty listing would otherwise be an 8-byte header
        assert_eq!(serve(&db, IOC_LIST, &req, 8).map(|b| b.len()), Ok(8));
        for cap in 0..8 {
            for nr in [IOC_LIST, IOC_STATUS, IOC_DATABASES] {
                assert_eq!(
                    serve(&db, nr, &req, cap),
                    Err(34),
                    "request {nr}, {cap} bytes"
                );
            }
        }
    }

    #[test]
    fn paging_advances_and_covers_every_entry() {
        use crate::provides::fuzz::Rng;
        use crate::provides::{
            IOC_LIST, IOC_PACKAGES, LIST_COLLAPSE, PACKAGES_ALL, parse_packages, parse_reply,
            request, serve,
        };
        let (db, names, paths) = generated_db("fuzz-paging", 7);
        let mut rng = Rng::new(8);
        let start = Instant::now();
        for case in 0..300 {
            let prefix = match rng.below(4) {
                0 => String::new(),
                1 => {
                    let p = rng.pick(&paths).clone();
                    random_cut(&mut rng, &p)
                }
                _ => {
                    let n = rng.pick(&names).clone();
                    random_cut(&mut rng, &n)
                }
            };
            // room for one entry at least, small enough for many pages
            let cap = 136 + rng.below(1_000);
            let ask = |nr, flags, after: &str| {
                let req =
                    request(flags, &prefix, after, "", 16 + prefix.len() + after.len()).unwrap();
                serve(&db, nr, &req, cap).unwrap_or_else(|e| panic!("case {case}: errno {e}"))
            };
            for collapse in [false, true] {
                let want = db
                    .list_provided(H, &prefix, "", collapse, usize::MAX)
                    .unwrap();
                let flags = if collapse { LIST_COLLAPSE } else { 0 };
                let mut got: Vec<crate::Provided> = Vec::new();
                for round in 0.. {
                    assert!(round <= want.len(), "case {case}: paging does not end");
                    let after = got.last().map(|p| p.path.clone()).unwrap_or_default();
                    let (page, more) = parse_reply(&ask(IOC_LIST, flags, &after)).unwrap();
                    // strictly after the resume key, in order
                    let mut prev = after;
                    for p in &page {
                        assert!(prev.is_empty() || p.path > prev, "case {case}");
                        prev = p.path.clone();
                    }
                    got.extend(page);
                    if !more {
                        break;
                    }
                }
                assert_eq!(got, want, "case {case}: {prefix:?} collapse {collapse}");
            }
            for all in [false, true] {
                let want = db.list_packages(H, &prefix, "", all, usize::MAX).unwrap();
                let flags = if all { PACKAGES_ALL } else { 0 };
                let mut got: Vec<crate::provides::PackageInfo> = Vec::new();
                for round in 0.. {
                    assert!(round <= want.len(), "case {case}: paging does not end");
                    let after = got.last().map(|p| p.name.clone()).unwrap_or_default();
                    let (page, more) = parse_packages(&ask(IOC_PACKAGES, flags, &after)).unwrap();
                    let mut prev = after;
                    for p in &page {
                        assert!(
                            prev.is_empty() || cmp_collated(&p.name, &prev).is_gt(),
                            "case {case}"
                        );
                        prev = p.name.clone();
                    }
                    got.extend(page);
                    if !more {
                        break;
                    }
                }
                assert_eq!(got, want, "case {case}: {prefix:?} all {all}");
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn lookups_of_random_names_never_panic() {
        use crate::provides::fuzz::Rng;
        let (db, names, _) = generated_db("fuzz-lookup", 9);
        let mut rng = Rng::new(10);
        let oses = ["any", "linux", "darwin", "windows", "bsd", ""];
        let archs = ["any", "386", "amd64", "arm", "arm64", "riscv64", "vax", ""];
        let start = Instant::now();
        let (mut roots, mut links) = (0, 0);
        for case in 0..20_000 {
            let full = rng.pick(&names).clone();
            // a name cut at one of its dots
            let dots: Vec<usize> = full.match_indices('.').map(|(i, _)| i).collect();
            let cut = full[..*rng.pick(&dots)].to_string();
            let name = match rng.below(7) {
                0 => rng.string(80),
                1 => full,
                2 => cut,
                3 | 4 => format!(
                    "{}.{}.{}",
                    if rng.one_in(2) { cut } else { full },
                    rng.pick(&oses),
                    rng.pick(&archs)
                ),
                5 => rng
                    .pick(&["a.", ".", "x", "é."])
                    .repeat(1 + rng.below(4096)),
                _ => {
                    // damaged bytes: the FUSE layer refuses names that are
                    // not UTF-8, so only valid (lossy) strings get here
                    let mut b = full.into_bytes();
                    rng.mutate(&mut b);
                    String::from_utf8_lossy(&b).into_owned()
                }
            };
            let t = Instant::now();
            let r = db.lookup(&name);
            assert!(
                t.elapsed() < Duration::from_secs(1),
                "case {case}: slow ({:?})",
                t.elapsed()
            );
            match r {
                Ok(Lookup::LdsoCache) => assert_eq!(name, "ld.so.cache"),
                Ok(Lookup::PackageRoot(p)) => {
                    assert!(
                        p.name() == name || name == format!("{}.linux.amd64", p.name()),
                        "case {case}: {name:?} is {:?}",
                        p.name()
                    );
                    roots += 1;
                }
                Ok(Lookup::PackageLink(p)) => {
                    let bare = ArchOs::split_suffix(&name).map_or(name.as_str(), |(b, _)| b);
                    assert!(
                        p.name().starts_with(&name) || p.name().starts_with(bare),
                        "case {case}: {name:?} links to {:?}",
                        p.name()
                    );
                    links += 1;
                }
                Err(_) => {}
            }
        }
        // the names that exist were found
        assert!(
            roots > 2_000 && links > 2_000,
            "{roots} roots, {links} links"
        );
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }
}
