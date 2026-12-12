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
use std::sync::atomic::Ordering;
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
use crate::sync::{LockExt as _, RwLockExt as _};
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
    inodes: RwLock<Inodes>,
    subs: RwLock<HashMap<ArchOs, Arc<SubDb>>>,
    /// One lock per platform whose database is being loaded: a platform
    /// is loaded (downloaded) once at a time, others are not held up.
    sub_load: Mutex<HashMap<ArchOs, Arc<Mutex<()>>>>,
    /// Platforms whose database failed to load: until when it is not
    /// tried again, and why (see [`Db::sub`]).
    sub_failed: Mutex<HashMap<ArchOs, (Instant, Error)>>,
    notify: RwLock<Option<NotifyFn>>,
    channel: RwLock<String>,
    net: Arc<Net>,
    /// Unsigned local images, when `Config::unsigned` is set.
    unsigned: RwLock<UnsignedState>,
    /// When the unsigned directory is due for a rescan, in milliseconds
    /// since `epoch`; the thread that moves it forward scans.
    unsigned_due: std::sync::atomic::AtomicU64,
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
#[derive(Default)]
struct Inodes {
    /// Next free inode.
    next: u64,
    /// Every package given inodes (never removed: numbers stay given).
    slots: Vec<Slot>,
    /// start inode → slot
    by_ino: BTreeMap<u64, usize>,
    /// package hash (key of an unsigned image) → slot
    by_hash: HashMap<[u8; 32], usize, ShaHash>,
}

impl Inodes {
    fn by_hash(&self, hash: &[u8; 32]) -> Option<&Slot> {
        self.by_hash.get(hash).map(|&i| &self.slots[i])
    }

    fn by_hash_mut(&mut self, hash: &[u8; 32]) -> Option<&mut Slot> {
        self.by_hash.get(hash).map(|&i| &mut self.slots[i])
    }

    /// The slot whose range has `ino`, if any (its count is not checked).
    fn owner(&self, ino: u64) -> Option<&Slot> {
        let (_, &i) = self.by_ino.range(..=ino).next_back()?;
        Some(&self.slots[i])
    }

    fn insert(&mut self, slot: Slot) {
        self.next = self.next.max(slot.start + u64::from(slot.count) + 1);
        self.by_hash.insert(slot.hash, self.slots.len());
        self.by_ino.insert(slot.start, self.slots.len());
        self.slots.push(slot);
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
}

/// The unsigned images found in `Config::unsigned`.
#[derive(Default)]
struct UnsignedState {
    /// full name → (file key, package), per platform
    by_archos: UnsignedMap,
    /// Files that could not be read as squashfs, by key: not retried (nor
    /// logged again) until they change.
    bad: std::collections::HashSet<[u8; 32]>,
}

/// How often the unsigned directory is rescanned, at most.
const UNSIGNED_RESCAN: Duration = Duration::from_secs(1);

/// The database of one platform.
pub struct SubDb {
    archos: ArchOs,
    store: RwLock<Store>,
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
        std::fs::create_dir_all(&cfg.path)?;
        let channel = RwLock::new(cfg.channel.clone());
        let net = Arc::new(Net::new(cfg.fetcher.0.clone(), cfg.offline));
        let db = Db {
            shared: Arc::new(Shared {
                channel,
                cfg,
                primary: OnceLock::new(),
                inodes: RwLock::new(Inodes {
                    next: FIRST_PKG_INO,
                    ..Default::default()
                }),
                subs: RwLock::new(HashMap::new()),
                sub_load: Mutex::new(HashMap::new()),
                sub_failed: Mutex::new(HashMap::new()),
                notify: RwLock::new(None),
                net,
                unsigned: RwLock::new(UnsignedState::default()),
                unsigned_due: Default::default(),
                epoch: Instant::now(),
            }),
        };
        let primary = db.shared.cfg.archos;
        let sub = db.sub(primary)?;
        let _ = db.shared.primary.set(sub);
        db.load_ldso_extra();
        // the unsigned images are known before any lookup (later scans
        // don't hold lookups up)
        db.scan_unsigned();
        Ok(db)
    }

    /// Load the databases of [`Config::ldso_extra`] not loaded yet.
    fn load_ldso_extra(&self) {
        for &ao in &self.shared.cfg.ldso_extra {
            if ao == self.shared.cfg.archos || self.shared.subs.read_or_recover().contains_key(&ao)
            {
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
        self.shared.channel.read_or_recover().clone()
    }

    /// Switch the release channel used to resolve partial names. Applies
    /// to every platform's database.
    pub fn set_channel(&self, channel: &str) {
        *self.shared.channel.write_or_recover() = channel.to_string();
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
        if let Some(s) = self.shared.subs.read_or_recover().get(&ao) {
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
        if let Some(s) = self.shared.subs.read_or_recover().get(&ao) {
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
            store: RwLock::new(Store::load(self.store_path(ao))),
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
        self.shared.subs.write_or_recover().insert(ao, sub.clone());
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
        let mut v: Vec<ArchOs> = self.shared.subs.read_or_recover().keys().copied().collect();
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
        ]
    }

    pub fn databases(&self) -> Vec<crate::provides::DatabaseInfo> {
        let primary = self.shared.cfg.archos;
        let subs: Vec<Arc<SubDb>> = self
            .shared
            .subs
            .read_or_recover()
            .values()
            .cloned()
            .collect();
        let mut out: Vec<_> = subs
            .iter()
            .map(|s| crate::provides::DatabaseInfo {
                name: self.name().to_string(),
                archos: s.archos,
                version: s.version(),
                packages: s.store.read_or_recover().len() as u64,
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
        let subs: Vec<Arc<SubDb>> = self
            .shared
            .subs
            .read_or_recover()
            .values()
            .cloned()
            .collect();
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
            sub.store.read_or_recover().mark_checked();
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
            sub.store.read_or_recover().mark_checked();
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
        let added = sub
            .store
            .write_or_recover()
            .merge_and_save(&stamp, parsed.packages, pins)?;
        crate::log!(
            "apkgdb: {}/{} now at version {stamp} ({added} new packages)",
            self.name(),
            ao
        );
        self.ldso_changed(sub);
        Ok(true)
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
            let p = self.shared.subs.read_or_recover().get(&primary).cloned();
            if let Some(p) = p {
                self.ldso_changed(&p);
            }
        }
    }

    fn build_ldso(&self, sub: &SubDb) -> Vec<u8> {
        // the other platforms' libraries, from the databases loaded (a
        // database loaded later rebuilds this)
        let extra: Vec<Arc<SubDb>> = if sub.archos == self.shared.cfg.archos {
            let subs = self.shared.subs.read_or_recover();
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
        let store = sub.store.read_or_recover();
        let extra_stores: Vec<_> = extra.iter().map(|s| s.store.read_or_recover()).collect();
        let unsigned = self.shared.unsigned.read_or_recover();
        let unsigned_entries = std::iter::once(sub.archos)
            .chain(extra.iter().map(|s| s.archos))
            .filter_map(|ao| unsigned.by_archos.get(&ao))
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
        let st = self.shared.unsigned.read_or_recover();
        let pkgs = st.by_archos.get(&ao)?;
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
        let st = self.shared.unsigned.read_or_recover();
        let mut v: Vec<String> = st
            .by_archos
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
        let Some(dir) = &self.shared.cfg.unsigned else {
            return;
        };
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
            let st = self.shared.unsigned.read_or_recover();
            let mut found = UnsignedMap::new();
            let mut rest = Vec::new();
            for f in files {
                let (ao, full, _, _, key) = &f;
                match st.by_archos.get(ao).and_then(|m| m.get(full)) {
                    Some(img) if img.key == *key => {
                        found
                            .entry(*ao)
                            .or_default()
                            .insert(full.clone(), img.clone());
                    }
                    _ if st.bad.contains(key) => {}
                    _ => rest.push(f),
                }
            }
            let kept: usize = found.values().map(BTreeMap::len).sum();
            let before: usize = st.by_archos.values().map(BTreeMap::len).sum();
            files = rest;
            (found, kept == before)
        };
        let mut changed = !unchanged;
        let mut bad = Vec::new();
        for (ao, full, path, size, key) in files {
            let fname = format!("{full}.squashfs");
            let (inodes, ldso) = match read_unsigned(&path) {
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
            found
                .entry(ao)
                .or_default()
                .insert(full, Arc::new(UnsignedImage { key, pkg, ldso }));
            changed = true;
        }
        {
            let mut st = self.shared.unsigned.write_or_recover();
            st.bad.extend(bad);
            if changed {
                st.by_archos = found;
            }
        }
        if changed {
            // the merged ld.so.cache includes the unsigned libraries
            if let Some(p) = self.shared.primary.get() {
                self.ldso_changed(p);
            }
        }
    }

    fn lookup_in(&self, sub: &SubDb, name: &str) -> Result<Lookup> {
        if !name.contains('.') {
            return Err(Error::NotFound);
        }
        let store = sub.store.read_or_recover();
        if let Some(p) = store.get(name) {
            return Ok(Lookup::PackageRoot(
                self.instantiate(&store, p, sub.archos, None)?,
            ));
        }
        // the channel only matters with pins (and is behind a lock)
        let p = if store.has_pins() {
            let channel = self.shared.channel.read_or_recover();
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
    pub fn provided(&self, archos: ArchOs, path: &str) -> Result<Vec<crate::Provided>> {
        let sub = self.sub(archos)?;
        let store = sub.store.read_or_recover();
        let Some(t) = store.provides() else {
            return Ok(Vec::new());
        };
        let channel = self.shared.channel.read_or_recover();
        let mut current = Current::new(&store, &channel);
        Ok(match t.find(path) {
            Some(i) => choose(&mut current, path, &t.entries(i)),
            None => Vec::new(),
        })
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
        let store = sub.store.read_or_recover();
        let Some(t) = store.provides() else {
            return Ok(Vec::new());
        };
        let channel = self.shared.channel.read_or_recover();
        // the same packages provide many of the paths of a page
        let mut current = Current::new(&store, &channel);
        let mut i = t.lower_bound(prefix);
        if !after.is_empty() {
            let resume = if after.ends_with('/') {
                t.lower_bound(&past_dir(after))
            } else {
                t.upper_bound(after)
            };
            i = i.max(resume);
        }
        let mut out = Vec::new();
        while i < t.len() && out.len() < limit {
            let path = t.path(i);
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
                i = t.lower_bound(&past_dir(dir));
                continue;
            }
            if let Some(best) = choose(&mut current, path, &t.entries(i)).into_iter().next() {
                out.push(best);
            }
            i += 1;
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
            let st = self.shared.unsigned.read_or_recover();
            st.by_archos
                .get(&archos)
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

        let store = sub.store.read_or_recover();
        let channel = self.shared.channel.read_or_recover();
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
        if let Some(pkg) = self.live(&p.hash) {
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
        Ok(self.register(pkg, at))
    }

    /// The instance of the package of `hash`, if there is one.
    fn live(&self, hash: &[u8; 32]) -> Option<Arc<Package>> {
        self.shared
            .inodes
            .read_or_recover()
            .by_hash(hash)?
            .pkg
            .upgrade()
    }

    /// Make `pkg` the instance for its hash, unless there is one already
    /// (which is returned then). A package seen before gets its inodes
    /// back, else new ones (at `at`, or the next free ones).
    fn register(&self, pkg: Arc<Package>, at: Option<u64>) -> Arc<Package> {
        let mut inodes = self.shared.inodes.write_or_recover();
        let since = now_secs();
        if let Some(slot) = inodes.by_hash_mut(pkg.hash()) {
            if let Some(p) = slot.pkg.upgrade() {
                return p;
            }
            // made again after it was dropped: same inodes
            pkg.set_start_ino(slot.start);
            slot.pkg = Arc::downgrade(&pkg);
            slot.keep = Some(pkg.clone());
            slot.since = since;
            return pkg;
        }
        // allocate inodes: one for the symlink, then the image's inodes
        let start = at.unwrap_or(inodes.next);
        pkg.set_start_ino(start);
        inodes.insert(Slot {
            start,
            hash: *pkg.hash(),
            archos: pkg.archos(),
            count: pkg.inode_count(),
            pkg: Arc::downgrade(&pkg),
            keep: Some(pkg.clone()),
            since,
        });
        drop(inodes);
        crate::log!("apkgdb: spawned package {} (inode {start})", pkg.name());
        pkg
    }

    /// Make again the package of the slot at `start`, dropped while idle:
    /// from its database's index, or the unsigned image of the same file.
    fn revive(&self, start: u64, hash: [u8; 32], archos: ArchOs) -> Result<Arc<Package>> {
        let sub = self.sub(archos)?;
        {
            let store = sub.store.read_or_recover();
            if let Some(p) = store.get_by_hash(&hash) {
                return self.instantiate(&store, p, archos, Some(start));
            }
        }
        self.scan_unsigned();
        let p = self
            .shared
            .unsigned
            .read_or_recover()
            .by_archos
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
            .read_or_recover()
            .slots
            .iter()
            .filter_map(|s| s.pkg.upgrade())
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
        let kept: Vec<(Arc<Package>, u64)> = self
            .shared
            .inodes
            .read_or_recover()
            .slots
            .iter()
            .filter_map(|s| Some((s.keep.clone()?, s.since)))
            .collect();
        let mut unloaded = 0;
        let mut release = Vec::new();
        for (p, since) in kept {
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
                release.push(p);
            }
        }
        if !release.is_empty() {
            let mut inodes = self.shared.inodes.write_or_recover();
            for p in release {
                if let Some(s) = inodes.by_hash_mut(p.hash())
                    && s.keep.as_ref().is_some_and(|k| Arc::ptr_eq(k, &p))
                {
                    // gone once nothing else holds it
                    s.keep = None;
                }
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
                .read_or_recover()
                .by_archos
                .get(&p.archos())
                .is_some_and(|m| m.values().any(|img| img.key == *p.hash()));
        }
        let sub = self.shared.subs.read_or_recover().get(&p.archos()).cloned();
        sub.is_some_and(|s| s.store.read_or_recover().get_by_hash(p.hash()).is_some())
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
        let inodes = self.shared.inodes.read_or_recover();
        let packages = inodes
            .by_ino
            .values()
            .map(|&i| {
                let s = &inodes.slots[i];
                (s.start, s.archos, s.hash)
            })
            .collect();
        InodeState {
            next: inodes.next,
            packages,
        }
    }

    /// Re-create the packages of `state` at their recorded inode numbers.
    /// Call before serving requests. Packages that can no longer be found
    /// are skipped (their inodes will report "not found"). Packages of an
    /// index get their inodes back at once, their objects are made on
    /// first use.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn restore_inodes(&self, state: &InodeState) -> Result<()> {
        {
            let mut inodes = self.shared.inodes.write_or_recover();
            inodes.next = inodes.next.max(state.next);
        }
        for &(start, ao, hash) in &state.packages {
            let sub = match self.sub(ao) {
                Ok(s) => s,
                Err(e) => {
                    crate::log!("apkgdb: restore: database {ao} unavailable: {e}");
                    continue;
                }
            };
            let store = sub.store.read_or_recover();
            match store.get_by_hash(&hash) {
                Some(p) => {
                    let mut inodes = self.shared.inodes.write_or_recover();
                    if inodes.by_hash(&hash).is_none() {
                        inodes.insert(Slot {
                            start,
                            hash,
                            archos: ao,
                            count: p.inodes,
                            pkg: Weak::new(),
                            keep: None,
                            since: 0,
                        });
                    }
                }
                None => {
                    // an unsigned image, if it is still the same file
                    self.scan_unsigned();
                    let p = self
                        .shared
                        .unsigned
                        .read_or_recover()
                        .by_archos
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
        let mut inodes = self.shared.inodes.write_or_recover();
        inodes.next = inodes.next.max(base);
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
        let inodes = self.shared.inodes.read_or_recover();
        let slot = inodes.owner(ino).ok_or(Error::NotFound)?;
        let (start, local) = (slot.start, ino - slot.start);
        if local > u64::from(slot.count) {
            return Err(Error::NotFound);
        }
        let pkg = match slot.pkg.upgrade() {
            Some(p) => p,
            None => {
                let (hash, archos) = (slot.hash, slot.archos);
                drop(inodes);
                self.revive(start, hash, archos)?
            }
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
        self.shared.inodes.read_or_recover().next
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
        self.store.read_or_recover().version.clone()
    }

    /// Number of packages.
    pub fn len(&self) -> usize {
        self.store.read_or_recover().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When this database was last checked against the repository (see
    /// [`Db::last_checked`]).
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.store.read_or_recover().last_checked()
    }

    /// Every package record of this database (metadata included).
    #[doc(hidden)]
    pub fn records(&self) -> Result<Vec<crate::apdb::PackageRecord>> {
        self.store.read_or_recover().records()
    }

    /// Every pin of this database, all channels.
    #[doc(hidden)]
    pub fn all_pins(&self) -> Vec<crate::apdb::Pin> {
        self.store
            .read_or_recover()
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
            .read_or_recover()
            .pins()
            .filter(|(c, _, _)| *c == channel)
            .map(|(_, p, v)| (p.to_string(), v.to_string()))
            .collect()
    }

    /// All package names in natural order.
    pub fn list(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .store
            .read_or_recover()
            .names()
            .map(String::from)
            .collect();
        crate::collate::natural_sort(&mut v);
        v
    }
}

/// Inode count of the squashfs image at `path` (from its superblock), and
/// the entries of its `/.ld.so.cache`, if it has one.
fn read_unsigned(path: &Path) -> Result<(u32, Vec<ldcache::Entry>)> {
    use std::io::Read;
    let mut dev = fstool::block::FileBackend::open_read_only(path).map_err(Error::fs)?;
    let sq = fstool::fs::squashfs::Squashfs::open(&mut dev).map_err(Error::fs)?;
    let inodes = sq.superblock().inode_count;
    let mut raw = Vec::new();
    let ldso = match sq.open_file_reader(&mut dev, "/.ld.so.cache") {
        Ok(mut r) => {
            r.read_to_end(&mut raw)?;
            ldcache::parse(&raw).unwrap_or_else(|e| {
                crate::log!("apkgdb: {}: bad /.ld.so.cache: {e}", path.display());
                Vec::new()
            })
        }
        Err(_) => Vec::new(),
    };
    Ok((inodes, ldso))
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

/// The version each name without version resolves to (see `resolve`),
/// remembered for the length of one query.
struct Current<'a> {
    store: &'a Store,
    channel: &'a str,
    seen: HashMap<&'a str, Option<&'a str>>,
}

impl<'a> Current<'a> {
    fn new(store: &'a Store, channel: &'a str) -> Self {
        Current {
            store,
            channel,
            seen: HashMap::new(),
        }
    }

    /// The full name `base` resolves to.
    fn of(&mut self, base: &'a str) -> Option<&'a str> {
        let (store, channel) = (self.store, self.channel);
        *self
            .seen
            .entry(base)
            .or_insert_with(|| resolve(store, channel, base, false).map(|p| p.name.as_str()))
    }
}

/// Order the providers of `path` (see [`Db::provided`]).
fn choose<'a>(
    current: &mut Current<'a>,
    path: &str,
    entries: &[crate::provides::Entry<'_>],
) -> Vec<crate::Provided> {
    let store = current.store;
    // name without version → (providing record, its package)
    let mut groups: BTreeMap<
        &str,
        Vec<(&crate::provides::Entry<'_>, &crate::store::StoredPackage)>,
    > = BTreeMap::new();
    for e in entries {
        if let Some(p) = store.package_at(e.rec) {
            groups.entry(unversioned(&p.name)).or_default().push((e, p));
        }
    }
    let mut out: Vec<(bool, &str, crate::Provided)> = groups
        .into_iter()
        .filter_map(|(base, cands)| {
            let cur = current.of(base);
            let found = cur.and_then(|r| cands.iter().find(|(_, p)| p.name == r));
            let (pick, is_current) = match found {
                Some(c) => (c, true),
                None => (
                    cands
                        .iter()
                        .max_by(|a, b| cmp_collated(&a.1.name, &b.1.name))?,
                    false,
                ),
            };
            let (e, p) = pick;
            Some((
                is_current,
                base,
                crate::Provided {
                    path: path.to_string(),
                    package: p.name.clone(),
                    mode: e.mode,
                    size: e.size,
                    symlink: (!e.target.is_empty()).then(|| e.target.to_string()),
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
                "repository"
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
        let store = sub.store.read_or_recover();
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
}
