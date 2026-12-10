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
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use crate::apdb;
use crate::error::{Error, Result};
use crate::http::{self, Fetcher, Net};
use crate::json::Value;
use crate::jwt;
use crate::ldcache;
use crate::osarch::ArchOs;
use crate::package::Package;
use crate::store::{PinUpdate, Store};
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
    next_ino: Mutex<u64>,
    /// start inode → package
    by_ino: RwLock<BTreeMap<u64, Arc<Package>>>,
    /// package hash → package (instantiated packages, all platforms)
    packages: Mutex<HashMap<[u8; 32], Arc<Package>>>,
    subs: RwLock<HashMap<ArchOs, Arc<SubDb>>>,
    sub_create: Mutex<()>,
    notify: RwLock<Option<NotifyFn>>,
    channel: RwLock<String>,
    net: Arc<Net>,
}

/// The database of one platform.
pub struct SubDb {
    archos: ArchOs,
    store: RwLock<Store>,
    ldso: RwLock<Arc<Vec<u8>>>,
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
                next_ino: Mutex::new(FIRST_PKG_INO),
                by_ino: RwLock::new(BTreeMap::new()),
                packages: Mutex::new(HashMap::new()),
                subs: RwLock::new(HashMap::new()),
                sub_create: Mutex::new(()),
                notify: RwLock::new(None),
                net,
            }),
        };
        let primary = db.shared.cfg.archos;
        db.sub(primary)?;
        Ok(db)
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
        self.shared.channel.read().unwrap().clone()
    }

    /// Switch the release channel used to resolve partial names. Applies
    /// to every platform's database.
    pub fn set_channel(&self, channel: &str) {
        *self.shared.channel.write().unwrap() = channel.to_string();
    }

    /// Set the virtual-file change callback.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn set_notify(&self, f: NotifyFn) {
        *self.shared.notify.write().unwrap() = Some(f);
    }

    fn store_path(&self, ao: ArchOs) -> PathBuf {
        let c = &self.shared.cfg;
        c.path
            .join(format!("{}.{}.{}.apkgdb", c.name, ao.os, ao.arch))
    }

    /// Database for platform `ao`, created (and downloaded) on first use.
    pub fn sub(&self, ao: ArchOs) -> Result<Arc<SubDb>> {
        if let Some(s) = self.shared.subs.read().unwrap().get(&ao) {
            return Ok(s.clone());
        }
        let _g = self.shared.sub_create.lock().unwrap();
        if let Some(s) = self.shared.subs.read().unwrap().get(&ao) {
            return Ok(s.clone());
        }
        let sub = Arc::new(SubDb {
            archos: ao,
            store: RwLock::new(Store::load(self.store_path(ao))),
            ldso: RwLock::new(Arc::new(Vec::new())),
            update_lock: Mutex::new(()),
        });
        if sub.version().is_empty() {
            // nothing local yet: this must succeed
            self.update_sub(&sub)?;
        } else {
            self.build_ldso(&sub);
        }
        self.shared.subs.write().unwrap().insert(ao, sub.clone());
        Ok(sub)
    }

    /// The primary (host platform) database.
    pub fn primary(&self) -> Arc<SubDb> {
        self.sub(self.shared.cfg.archos)
            .expect("primary database is created at open")
    }

    /// Platforms with an opened database.
    pub fn subs(&self) -> Vec<ArchOs> {
        let mut v: Vec<ArchOs> = self.shared.subs.read().unwrap().keys().copied().collect();
        v.sort();
        v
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
        let subs: Vec<Arc<SubDb>> = self.shared.subs.read().unwrap().values().cloned().collect();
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
        let _g = sub.update_lock.lock().unwrap();
        let ao = sub.archos;
        let current = sub.version();

        let token = self.shared.net.get_ok(&self.db_url(ao, "LATEST.jwt"))?;
        let token = String::from_utf8_lossy(&token).trim().to_string();
        if token == "NEW" {
            // repository exists but has no database yet
            sub.store.read().unwrap().mark_checked();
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
            sub.store.read().unwrap().mark_checked();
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
            .write()
            .unwrap()
            .merge_and_save(&stamp, parsed.packages, pins)?;
        crate::log!(
            "apkgdb: {}/{} now at version {stamp} ({added} new packages)",
            self.name(),
            ao
        );
        self.build_ldso(sub);
        Ok(true)
    }

    fn build_ldso(&self, sub: &SubDb) {
        let data = {
            let store = sub.store.read().unwrap();
            // one entry per (soname, flags); entries are visited in target
            // path order and the last one wins
            let mut uniq: BTreeMap<(String, i32), ldcache::Entry> = BTreeMap::new();
            for e in store.ldso_entries() {
                uniq.insert((e.key.clone(), e.flags), e.clone());
            }
            let mut entries: Vec<ldcache::Entry> = uniq.into_values().collect();
            ldcache::sort(&mut entries);
            crate::log!(
                "apkgdb: built ld.so.cache containing {} libs",
                entries.len()
            );
            ldcache::build(&entries)
        };
        *sub.ldso.write().unwrap() = Arc::new(data.clone());
        if sub.archos == self.shared.cfg.archos
            && let Some(n) = self.shared.notify.read().unwrap().as_ref()
        {
            n(LDSO_INO, 0, &data);
        }
    }

    /// The merged `ld.so.cache` of the primary database.
    pub fn ldso_cache(&self) -> Arc<Vec<u8>> {
        self.primary().ldso.read().unwrap().clone()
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
        let primary = self.shared.cfg.archos;
        let (sub, bare) = match ArchOs::split_suffix(name) {
            Some((bare, ao)) if ao == primary => (self.primary(), Some(bare)),
            Some((bare, ao)) => (self.sub(ao)?, Some(bare)),
            None => (self.primary(), None),
        };
        match self.lookup_in(&sub, name) {
            Err(e) if e.is_not_found() && bare.is_some() => self.lookup_in(&sub, bare.unwrap()),
            r => r,
        }
    }

    fn lookup_in(&self, sub: &SubDb, name: &str) -> Result<Lookup> {
        if !name.contains('.') {
            return Err(Error::NotFound);
        }
        let store = sub.store.read().unwrap();
        if let Some(p) = store.get(name) {
            return Ok(Lookup::PackageRoot(
                self.instantiate(&store, p, sub.archos, None)?,
            ));
        }
        // a pin on the active channel constrains the version
        let channel = self.channel();
        if channel != LATEST_CHANNEL
            && let Some(pin) = store.pin(&channel, name)
        {
            if let Some(p) = store.latest_with_prefix(&format!("{name}.{pin}")) {
                return Ok(Lookup::PackageLink(
                    self.instantiate(&store, p, sub.archos, None)?,
                ));
            }
            crate::log!(
                "apkgdb: warning: pinned version {pin:?} for {name:?} not found, falling back to latest"
            );
        }
        let p = store.latest_with_prefix(name).ok_or(Error::NotFound)?;
        Ok(Lookup::PackageLink(
            self.instantiate(&store, p, sub.archos, None)?,
        ))
    }

    /// Find a package by (partial) name and return it. Partial names resolve
    /// to the latest matching version.
    pub fn find(&self, name: &str) -> Result<Arc<Package>> {
        match self.lookup(name)? {
            Lookup::PackageRoot(p) | Lookup::PackageLink(p) => Ok(p),
            Lookup::LdsoCache => Err(Error::NotFound),
        }
    }

    fn instantiate(
        &self,
        store: &Store,
        p: &crate::store::StoredPackage,
        archos: ArchOs,
        at: Option<u64>,
    ) -> Result<Arc<Package>> {
        let mut pkgs = self.shared.packages.lock().unwrap();
        if let Some(pkg) = pkgs.get(&p.hash) {
            return Ok(pkg.clone());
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
        // allocate inodes: one for the symlink, then the image's inodes
        let start = {
            let mut next = self.shared.next_ino.lock().unwrap();
            let s = at.unwrap_or(*next);
            *next = (*next).max(s + u64::from(p.inodes) + 1);
            s
        };
        pkg.set_start_ino(start);
        self.shared
            .by_ino
            .write()
            .unwrap()
            .insert(start, pkg.clone());
        pkgs.insert(p.hash, pkg.clone());
        crate::log!("apkgdb: spawned package {} (inode {start})", pkg.name());
        Ok(pkg)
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
        let mut loaded: Vec<Arc<Package>> = self
            .shared
            .packages
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.is_open())
            .cloned()
            .collect();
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
    pub fn unload_idle(&self, max_idle: std::time::Duration) -> usize {
        let cutoff = std::time::SystemTime::now()
            .checked_sub(max_idle)
            .unwrap_or(std::time::UNIX_EPOCH);
        let instances: Vec<Arc<Package>> = self
            .shared
            .packages
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        instances
            .iter()
            .filter(|p| p.unload_if_idle(cutoff))
            .count()
    }

    pub fn clean_cache(&self, max_age: std::time::Duration) -> Result<crate::cache::CacheCleanup> {
        use crate::cache;
        let cutoff = std::time::SystemTime::now()
            .checked_sub(max_age)
            .unwrap_or(std::time::UNIX_EPOCH);
        let root = self.shared.cfg.path.join(&self.shared.cfg.name);
        let mut out = cache::CacheCleanup::default();

        let instances: Vec<Arc<Package>> = self
            .shared
            .packages
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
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
            // packages instantiated meanwhile must not lose their file
            let pkgs = self.shared.packages.lock().unwrap();
            let known: std::collections::HashSet<&Path> =
                pkgs.values().map(|p| p.local_path()).collect();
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
        let next = *self.shared.next_ino.lock().unwrap();
        let packages = self
            .shared
            .by_ino
            .read()
            .unwrap()
            .iter()
            .map(|(&start, p)| (start, p.archos(), *p.hash()))
            .collect();
        InodeState { next, packages }
    }

    /// Re-create the packages of `state` at their recorded inode numbers.
    /// Call before serving requests. Packages that can no longer be found
    /// are skipped (their inodes will report "not found").
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn restore_inodes(&self, state: &InodeState) -> Result<()> {
        {
            let mut next = self.shared.next_ino.lock().unwrap();
            *next = (*next).max(state.next);
        }
        for &(start, ao, hash) in &state.packages {
            let sub = match self.sub(ao) {
                Ok(s) => s,
                Err(e) => {
                    crate::log!("apkgdb: restore: database {ao} unavailable: {e}");
                    continue;
                }
            };
            let store = sub.store.read().unwrap();
            match store.get_by_hash(&hash) {
                Some(p) => {
                    self.instantiate(&store, p, ao, Some(start))?;
                }
                None => crate::log!("apkgdb: restore: package at inode {start} no longer exists"),
            }
        }
        Ok(())
    }

    /// Start allocating inodes at `base` or above. Used when taking over a
    /// mount whose previous inode numbering is unknown, so stale kernel
    /// references cannot alias new packages.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn reserve_inodes(&self, base: u64) {
        let mut next = self.shared.next_ino.lock().unwrap();
        *next = (*next).max(base);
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
        let map = self.shared.by_ino.read().unwrap();
        let (&start, pkg) = map.range(..=ino).next_back().ok_or(Error::NotFound)?;
        let local = ino - start;
        if local == 0 {
            return Ok(Node::PackageLink(pkg.clone()));
        }
        if local > u64::from(pkg.inode_count()) {
            return Err(Error::NotFound);
        }
        Ok(Node::InPackage(pkg.clone(), local as u32))
    }

    /// Total number of inodes handed out so far (for statfs).
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn inodes_allocated(&self) -> u64 {
        *self.shared.next_ino.lock().unwrap()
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
        self.store.read().unwrap().version.clone()
    }

    /// Number of packages.
    pub fn len(&self) -> usize {
        self.store.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// When this database was last checked against the repository (see
    /// [`Db::last_checked`]).
    pub fn last_checked(&self) -> Option<SystemTime> {
        self.store.read().unwrap().last_checked()
    }

    /// Every package record of this database (metadata included).
    #[doc(hidden)]
    pub fn records(&self) -> Result<Vec<crate::apdb::PackageRecord>> {
        self.store.read().unwrap().records()
    }

    /// Every pin of this database, all channels.
    #[doc(hidden)]
    pub fn all_pins(&self) -> Vec<crate::apdb::Pin> {
        self.store
            .read()
            .unwrap()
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
            .unwrap()
            .pins()
            .filter(|(c, _, _)| *c == channel)
            .map(|(_, p, v)| (p.to_string(), v.to_string()))
            .collect()
    }

    /// All package names in natural order.
    pub fn list(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .store
            .read()
            .unwrap()
            .names()
            .map(String::from)
            .collect();
        crate::collate::natural_sort(&mut v);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osarch::{Arch, Os};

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
