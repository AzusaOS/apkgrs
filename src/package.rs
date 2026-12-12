//! A single package: lazily downloaded, verified, and browsable through its
//! squashfs image (superblock validated by `fstool`, tables read in `meta`).
//!
//! Two APIs are offered:
//!
//! * a path API (`stat`, `read_dir`, `read_link`, `read_at`, `read_file`)
//!   for library users, and
//! * a node API keyed by *local inode numbers* (`1` is the package root),
//!   used by the FUSE layer. Local numbers are squashfs inode numbers with
//!   the root swapped to `1`, exactly as the Go implementation numbered them.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fstool::block::BlockDevice;
use fstool::fs::EntryKind;
use fstool::fs::squashfs::Squashfs;

use crate::error::{Error, Result};
use crate::http::Net;
use crate::json::Value;
use crate::membudget::{self, Charge};
use crate::remote::RemoteFile;
use crate::sync::{LockExt as _, RwLockExt as _};

/// How long a failed download is remembered before retrying.
const RETRY_AFTER: Duration = Duration::from_secs(10);
/// First delay before background filling retries a package that failed.
const FILL_RETRY_MIN: Duration = Duration::from_secs(60);
/// Longest delay between background filling retries of a package.
const FILL_RETRY_MAX: Duration = Duration::from_secs(3600);

/// Kind of a filesystem node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    CharDevice,
    BlockDevice,
    Fifo,
    Socket,
}

impl FileKind {
    fn from_entry(k: EntryKind) -> FileKind {
        match k {
            EntryKind::Dir => FileKind::Dir,
            EntryKind::Symlink => FileKind::Symlink,
            EntryKind::Char => FileKind::CharDevice,
            EntryKind::Block => FileKind::BlockDevice,
            EntryKind::Fifo => FileKind::Fifo,
            EntryKind::Socket => FileKind::Socket,
            _ => FileKind::File,
        }
    }

    /// `S_IFMT` bits for this kind.
    pub fn mode_bits(self) -> u32 {
        match self {
            FileKind::Fifo => 0o010000,
            FileKind::CharDevice => 0o020000,
            FileKind::Dir => 0o040000,
            FileKind::BlockDevice => 0o060000,
            FileKind::File => 0o100000,
            FileKind::Symlink => 0o120000,
            FileKind::Socket => 0o140000,
        }
    }

    /// `DT_*` value for directory listings.
    pub fn dirent_type(self) -> u32 {
        self.mode_bits() >> 12
    }
}

/// Attributes of a node inside a package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attr {
    /// Local inode number (1 = package root).
    pub ino: u32,
    pub kind: FileKind,
    /// Permission bits (including setuid/setgid/sticky).
    pub perm: u16,
    pub uid: u32,
    pub gid: u32,
    pub mtime: u32,
    pub size: u64,
}

impl Attr {
    /// Full `st_mode`.
    pub fn mode(&self) -> u32 {
        self.kind.mode_bits() | u32::from(self.perm & 0o7777)
    }
}

/// One directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirEntry {
    pub name: String,
    /// Local inode number.
    pub ino: u32,
    pub kind: FileKind,
}

/// Where a package's squashfs image is read from.
#[derive(Clone)]
enum Image {
    /// The repository's package, fetched on demand and verified block by
    /// block against its signed hash table.
    Remote(Arc<RemoteFile>),
    /// An unsigned local squashfs image (see `Config::unsigned`): read as
    /// it is, nothing is verified.
    Local(Arc<LocalImage>),
}

struct LocalImage {
    file: crate::remote::pio::PFile,
    len: u64,
}

impl Image {
    fn data_len(&self) -> u64 {
        match self {
            Image::Remote(r) => r.data_len(),
            Image::Local(l) => l.len,
        }
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        match self {
            Image::Remote(r) => r.read_at(offset, buf),
            Image::Local(l) => {
                if offset >= l.len {
                    return Ok(0);
                }
                let len = (buf.len() as u64).min(l.len - offset) as usize;
                Ok(l.file.read_at(&mut buf[..len], offset)?)
            }
        }
    }
}

/// `fstool` block device over a package image.
struct PkgDevice {
    image: Image,
    pos: u64,
}

impl Read for PkgDevice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .image
            .read_at(self.pos, buf)
            .map_err(io::Error::other)?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for PkgDevice {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "read-only package",
        ))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for PkgDevice {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let len = self.image.data_len() as i128;
        let p = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => len + d as i128,
        };
        if p < 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "negative seek"));
        }
        self.pos = p as u64;
        Ok(self.pos)
    }
}

impl BlockDevice for PkgDevice {
    fn block_size(&self) -> u32 {
        512
    }
    fn total_size(&self) -> u64 {
        self.image.data_len()
    }
    fn sync(&mut self) -> fstool::Result<()> {
        Ok(())
    }
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> fstool::Result<()> {
        let n = self
            .image
            .read_at(offset, buf)
            .map_err(|e| fstool::Error::Io(io::Error::other(e)))?;
        if n != buf.len() {
            return Err(fstool::Error::OutOfBounds {
                offset,
                len: buf.len() as u64,
                size: self.image.data_len(),
            });
        }
        Ok(())
    }
}

/// A directory listing with a name index.
struct Dir {
    list: Arc<Vec<DirEntry>>,
    /// Positions in `list` sorted by name; `None` when `list` itself is
    /// sorted (squashfs writers sort entries, so this is the usual case).
    order: Option<Vec<u32>>,
}

impl Dir {
    fn new(list: Vec<DirEntry>) -> Dir {
        let order = if list.is_sorted_by(|a, b| a.name < b.name) {
            None
        } else {
            let mut o: Vec<u32> = (0..list.len() as u32).collect();
            o.sort_by(|&a, &b| list[a as usize].name.cmp(&list[b as usize].name));
            Some(o)
        };
        Dir {
            list: Arc::new(list),
            order,
        }
    }

    /// The entry called `name`, in O(log n).
    fn find(&self, name: &str) -> Option<&DirEntry> {
        let l = &self.list;
        match &self.order {
            None => l
                .binary_search_by(|e| e.name.as_str().cmp(name))
                .ok()
                .map(|i| &l[i]),
            Some(o) => o
                .binary_search_by(|&i| l[i as usize].name.as_str().cmp(name))
                .ok()
                .map(|i| &l[o[i] as usize]),
        }
    }
}

#[derive(Default)]
struct Nodes {
    attrs: HashMap<u32, Attr>,
    dirs: HashMap<u32, Arc<Dir>>,
    /// squashfs inode reference of every node seen in a listing (and of
    /// the root).
    refs: HashMap<u32, u64>,
    /// What the maps hold (estimated), charged to the memory budget.
    charge: Charge,
}

/// Estimated memory of a cached attribute (hash map slot included).
const ATTR_BYTES: usize = 2 * std::mem::size_of::<(u32, Attr)>();
/// Estimated memory of a directory entry, besides its name: the entry, its
/// inode reference and name index slots.
const ENTRY_BYTES: usize =
    std::mem::size_of::<DirEntry>() + 2 * std::mem::size_of::<(u32, u64)>() + 4;
/// Estimated memory of a cached directory, besides its entries.
const DIR_BYTES: usize = 128;
/// Estimated memory of an open package besides its tables and caches
/// (structures, superblock, file handle).
const OPEN_BYTES: usize = 4096;
/// Estimated overhead of a cache entry (map slot, reference count).
const ENTRY_OVERHEAD: usize = 64;

/// Decoded file inodes kept per package (block lists: 4 bytes a block).
const CACHED_FILES: usize = 256;

/// Bounded, approximately LRU map of shared values, meant to sit in a
/// `RwLock`: lookups need only the read lock, so parallel readers of
/// cached entries don't serialize. The clock ticks on each insertion (a
/// miss), and a lookup stamps its entry with the current tick: entries
/// used since the last miss tie, which is all eviction needs. Eviction
/// scans for the oldest entry: fine for the few hundred entries these hold.
///
/// Every entry is charged to the process-wide memory budget with the
/// weight given when inserted (see [`membudget`]); its owner calls
/// [`membudget::maybe_reclaim`] after inserting, once the lock is released.
struct Lru<K, V> {
    /// Entry: last use, value, weight in bytes.
    map: HashMap<K, (AtomicU64, Arc<V>, usize)>,
    tick: AtomicU64,
    cap: usize,
    /// Sum of the weights of the entries.
    charge: Charge,
}

impl<K: std::hash::Hash + Eq + Copy, V> Lru<K, V> {
    fn new(cap: usize) -> Lru<K, V> {
        Lru {
            map: HashMap::new(),
            tick: AtomicU64::new(0),
            cap,
            charge: Charge::default(),
        }
    }

    /// Run `f` on the entry for `k`, marking it used.
    fn with<R>(&self, k: K, f: impl FnOnce(&Arc<V>) -> R) -> Option<R> {
        let (stamp, v, _) = self.map.get(&k)?;
        let now = self.tick.load(Ordering::Relaxed);
        // written only when it changes: hot entries stay shared in caches
        if stamp.load(Ordering::Relaxed) != now {
            stamp.store(now, Ordering::Relaxed);
        }
        Some(f(v))
    }

    fn get(&self, k: K) -> Option<Arc<V>> {
        self.with(k, Arc::clone)
    }

    /// Cache `v`, of `weight` bytes, for `k` (or return the one another
    /// thread cached meanwhile), evicting the least recently used beyond
    /// the bound.
    fn insert(&mut self, k: K, v: V, weight: usize) -> Arc<V> {
        if let Some(v) = self.get(k) {
            return v;
        }
        while self.map.len() >= self.cap.max(1) {
            let Some(old) = self
                .map
                .iter()
                .min_by_key(|e| e.1.0.load(Ordering::Relaxed))
                .map(|e| *e.0)
            else {
                break;
            };
            self.remove(old);
        }
        let tick = *self.tick.get_mut() + 1;
        *self.tick.get_mut() = tick;
        let v = Arc::new(v);
        self.charge.add(weight);
        self.map
            .insert(k, (AtomicU64::new(tick), v.clone(), weight));
        v
    }

    fn remove(&mut self, k: K) {
        // a user of the value keeps its own reference until it is done
        if let Some((_, _, w)) = self.map.remove(&k) {
            self.charge.sub(w);
        }
    }

    /// Evict the least recently used entries until `want` bytes are
    /// released or the cache is empty; returns the bytes released.
    fn shrink(&mut self, want: usize) -> usize {
        let held = self.charge.get();
        if want >= held {
            self.clear();
            return held;
        }
        let mut by_age: Vec<(u64, K)> = self
            .map
            .iter()
            .map(|(k, e)| (e.0.load(Ordering::Relaxed), *k))
            .collect();
        by_age.sort_unstable_by_key(|e| e.0);
        for (_, k) in by_age {
            if held - self.charge.get() >= want {
                break;
            }
            self.remove(k);
        }
        held - self.charge.get()
    }

    fn clear(&mut self) {
        self.map.clear();
        self.charge.sub(self.charge.get());
    }

    #[cfg(test)]
    /// Bytes charged for the entries.
    fn charged(&self) -> usize {
        self.charge.get()
    }

    /// The charge is the sum of the entries' weights.
    #[cfg(test)]
    fn check(&self) {
        let sum: usize = self.map.values().map(|e| e.2).sum();
        assert_eq!(sum, self.charge.get());
    }
}

/// An opened (downloaded header + hash table, mounted squashfs) package.
struct Opened {
    /// The image's tables and this structure, charged to the budget (the
    /// caches charge themselves).
    _base: Charge,
    image: Image,
    /// squashfs inode number of the root directory
    root_n: u32,
    /// Read-mostly: filled as directories are listed.
    nodes: RwLock<Nodes>,
    /// Decoded regular file inodes, by local inode number.
    files: RwLock<Lru<u32, meta::File>>,
    meta: meta::Meta,
}

enum State {
    Closed,
    Open(Arc<Opened>),
    Failed(Instant, String),
}

/// What of a package the memory budget reclaims from (see [`membudget`]):
/// it outlives neither the package nor its registration.
struct Live {
    /// Read-locked by every access (to clone the opened package), written
    /// only to open, unload or evict it.
    state: RwLock<State>,
    /// Last access, seconds since the Unix epoch (0: never).
    last_used: AtomicU64,
    /// [`membudget::clock`] at the last access.
    stamp: AtomicU64,
    /// Registered with the memory budget (on first open).
    registered: AtomicBool,
}

impl Live {
    /// The opened package, if open; `None` too when the state is locked
    /// (being opened or closed): reclaiming does not wait for that.
    fn try_opened(&self) -> Option<Arc<Opened>> {
        let st = match self.state.try_read() {
            Ok(st) => st,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        };
        match &*st {
            State::Open(o) => Some(o.clone()),
            _ => None,
        }
    }
}

impl membudget::Reclaim for Live {
    fn stamp(&self) -> u64 {
        self.stamp.load(Ordering::Relaxed)
    }

    fn shrink(&self, want: usize) -> usize {
        self.try_opened().map_or(0, |o| o.shrink(want))
    }

    fn close_if_idle(&self, before: u64) -> bool {
        let mut st = match self.state.try_write() {
            Ok(st) => st,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return false,
        };
        if self.last_used.load(Ordering::Relaxed) >= before {
            return false;
        }
        close(&mut st)
    }
}

/// Close an open package: its caches go at once, even while a read in
/// progress keeps the rest until it is done. Returns whether it was open.
fn close(st: &mut State) -> bool {
    let State::Open(o) = &*st else {
        return false;
    };
    o.files.write_or_recover().clear();
    o.meta.clear();
    *st = State::Closed;
    true
}

/// Result of [`Package::evict_if_idle`].
pub(crate) enum Evict {
    Kept,
    Removed(u64),
    Absent,
}

/// A package of a database.
pub struct Package {
    name: String,
    hash: [u8; 32],
    size: u64,
    inodes: u32,
    rel_path: String,
    url: String,
    net: Arc<Net>,
    local: PathBuf,
    header: Vec<u8>,
    sig: Vec<u8>,
    meta: Vec<u8>,
    archos: crate::osarch::ArchOs,
    start_ino: AtomicU64,
    /// State and use, shared with the memory budget.
    live: Arc<Live>,
    /// Every block of the local file was verified present (background
    /// filling is done); survives unloading, reset when the file is evicted.
    complete: AtomicBool,
    /// Background filling after a failure: not before `.0`; `.1` is the
    /// next delay (doubling up to an hour, reset on success).
    fill_backoff: Mutex<(Option<Instant>, Duration)>,
    /// A local unsigned squashfs image at `local` (see `Config::unsigned`).
    unsigned: bool,
}

impl std::fmt::Debug for Package {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Package")
            .field("name", &self.name)
            .field("path", &self.rel_path)
            .finish()
    }
}

impl Package {
    /// An unsigned local squashfs image at `path`, of `size` bytes with
    /// `inodes` inodes, named `name` (full name, `.os.arch` included).
    /// `key` identifies this version of the file (path, size, mtime).
    pub(crate) fn new_unsigned(
        name: String,
        key: [u8; 32],
        path: PathBuf,
        size: u64,
        inodes: u32,
        archos: crate::osarch::ArchOs,
        net: Arc<Net>,
    ) -> Package {
        let mut meta = String::from("{\"full_name\":");
        crate::json::write_str(&mut meta, &name);
        meta.push_str(",\"unsigned\":true}");
        let mut p = Package::new(
            name,
            key,
            size,
            inodes,
            path.to_string_lossy().into_owned(),
            format!("file://{}", path.display()),
            net,
            path,
            Vec::new(),
            Vec::new(),
            meta.into_bytes(),
            archos,
        );
        p.unsigned = true;
        // nothing to download
        p.complete = AtomicBool::new(true);
        p
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        name: String,
        hash: [u8; 32],
        size: u64,
        inodes: u32,
        rel_path: String,
        url: String,
        net: Arc<Net>,
        local: PathBuf,
        header: Vec<u8>,
        sig: Vec<u8>,
        meta: Vec<u8>,
        archos: crate::osarch::ArchOs,
    ) -> Package {
        Package {
            archos,
            name,
            hash,
            size,
            inodes,
            rel_path,
            url,
            net,
            local,
            header,
            sig,
            meta,
            start_ino: AtomicU64::new(0),
            live: Arc::new(Live {
                state: RwLock::new(State::Closed),
                last_used: AtomicU64::new(0),
                stamp: AtomicU64::new(0),
                registered: AtomicBool::new(false),
            }),
            complete: AtomicBool::new(false),
            fill_backoff: Mutex::new((None, FILL_RETRY_MIN)),
            unsigned: false,
        }
    }

    /// Full package name, e.g. `sys-libs.zlib.libs.1.3.1.linux.amd64`.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Platform database this package belongs to.
    pub fn archos(&self) -> crate::osarch::ArchOs {
        self.archos
    }

    /// Package id: sha256 of its signed header.
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Size of the `.apkg` file.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// Number of inodes in the package image: the package-local inode
    /// numbers ([`Attr::ino`], [`DirEntry::ino`]) run from 1 to this.
    pub fn inode_count(&self) -> u32 {
        self.inodes
    }

    /// Path relative to the repository's `dist/<db>/`.
    pub fn repo_path(&self) -> &str {
        &self.rel_path
    }

    /// Download URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Location of the local cache file.
    pub fn local_path(&self) -> &std::path::Path {
        &self.local
    }

    /// Raw JSON metadata (from the signed database).
    pub fn meta_raw(&self) -> &[u8] {
        &self.meta
    }

    /// Parsed metadata.
    pub fn meta(&self) -> Result<Value> {
        Value::parse(&self.meta).map_err(Error::Format)
    }

    /// Base of this package's inode range in its [`Db`](crate::Db): the
    /// symlink from a partial name is `start_ino()`, and package-local inode
    /// `n` (the root directory is 1) is `start_ino() + n`, so the range is
    /// `start_ino()..=start_ino() + inode_count()`. Assigned when the
    /// database first hands the package out, and stable for the life of the
    /// `Db`; these are the inode numbers the FUSE server exposes.
    pub fn start_ino(&self) -> u64 {
        self.start_ino.load(Ordering::Acquire)
    }

    pub(crate) fn set_start_ino(&self, v: u64) {
        self.start_ino.store(v, Ordering::Release);
    }

    /// When the package was last accessed by this process, if ever.
    pub fn last_used(&self) -> Option<SystemTime> {
        match self.live.last_used.load(Ordering::Relaxed) {
            0 => None,
            s => Some(UNIX_EPOCH + Duration::from_secs(s)),
        }
    }

    /// Whether this is an unsigned local image (see
    /// [`Config::unsigned`](crate::Config::unsigned)) rather than a signed,
    /// verified repository package.
    pub fn is_unsigned(&self) -> bool {
        self.unsigned
    }

    /// Whether the package image is currently open in this process.
    pub fn is_open(&self) -> bool {
        matches!(*self.live.state.read_or_recover(), State::Open(_))
    }

    /// Unload the package from memory if it was not used since `cutoff`:
    /// its squashfs index, hash table and node caches are dropped, the
    /// cache file stays, and the next access reopens it from disk (inode
    /// numbers are unchanged). Returns whether it was unloaded.
    pub(crate) fn unload_if_idle(&self, cutoff: SystemTime) -> bool {
        let mut st = self.live.state.write_or_recover();
        if self.last_used().is_some_and(|t| t >= cutoff) {
            return false;
        }
        close(&mut st)
    }

    /// One step of background filling (see [`Db::fill_step`](crate::Db::fill_step)):
    /// `None` when there is nothing to do (not loaded, or complete), else
    /// the bytes downloaded (0 when the step only verified local blocks).
    /// Does not count as use: an idle package still gets unloaded.
    ///
    /// A failure (network, missing file) holds the package back from
    /// filling for a minute, doubling up to an hour; blocks served corrupt
    /// are skipped for a while (see `remote`), so neither makes it
    /// download in a loop.
    pub(crate) fn fill_step(&self, max_download: u64) -> Result<Option<u64>> {
        if self.complete.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if let (Some(until), _) = *self.fill_backoff.lock_or_recover()
            && Instant::now() < until
        {
            return Ok(None);
        }
        let o = match &*self.live.state.read_or_recover() {
            State::Open(o) => o.clone(),
            _ => return Ok(None),
        };
        let Image::Remote(remote) = &o.image else {
            return Ok(None);
        };
        let f = match remote.fill(max_download, 16 << 20) {
            Ok(f) => f,
            Err(e) => {
                let mut b = self.fill_backoff.lock_or_recover();
                let delay = b.1;
                *b = (
                    Some(Instant::now() + delay),
                    (delay * 2).min(FILL_RETRY_MAX),
                );
                return Err(e);
            }
        };
        *self.fill_backoff.lock_or_recover() = (None, FILL_RETRY_MIN);
        if f.complete {
            self.complete.store(true, Ordering::Relaxed);
            crate::log!("apkgdb: {} is fully downloaded", self.name);
        }
        if f.stalled {
            return Ok(None);
        }
        Ok(Some(f.downloaded))
    }

    /// Drop the local cache file if the package was not used since
    /// `cutoff`, closing it first. The next access reopens it and fetches
    /// again.
    pub(crate) fn evict_if_idle(&self, cutoff: SystemTime) -> Result<Evict> {
        if self.unsigned {
            // not a cache file: never deleted
            return Ok(Evict::Absent);
        }
        let mut st = self.live.state.write_or_recover();
        if let Some(t) = self.last_used()
            && t >= cutoff
        {
            if matches!(*st, State::Open(_)) {
                // in use: make the age visible to other processes' cleanup
                if let Ok(f) = std::fs::File::options().write(true).open(&self.local) {
                    let _ = f.set_modified(t);
                }
            }
            return Ok(Evict::Kept);
        }
        let res = match std::fs::symlink_metadata(&self.local) {
            Ok(m) if m.is_file() => {
                if self.last_used().is_none() && m.modified().is_ok_and(|t| t >= cutoff) {
                    return Ok(Evict::Kept);
                }
                std::fs::remove_file(&self.local)?;
                self.complete.store(false, Ordering::Relaxed);
                Evict::Removed(crate::cache::disk_usage(&m))
            }
            Ok(_) => return Ok(Evict::Kept),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Evict::Absent,
            Err(e) => return Err(e.into()),
        };
        close(&mut st);
        Ok(res)
    }

    fn opened(&self) -> Result<Arc<Opened>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_secs().max(1));
        // written once a second at most: a store on every access would
        // bounce the cache line between parallel readers
        let live = &*self.live;
        if live.last_used.load(Ordering::Relaxed) != now {
            live.last_used.store(now, Ordering::Relaxed);
        }
        // the same for the budget's use clock, which moves on cache misses
        let tick = membudget::clock();
        if live.stamp.load(Ordering::Relaxed) != tick {
            live.stamp.store(tick, Ordering::Relaxed);
        }
        // In local-only mode (see `remote::local_only`) the state lock is
        // not waited for: its holder may be opening the package, which can
        // mean downloading its hash table.
        let local_only = crate::remote::is_local_only();
        if local_only {
            match live.state.try_read() {
                Ok(st) => {
                    if let State::Open(o) = &*st {
                        return Ok(o.clone());
                    }
                }
                Err(std::sync::TryLockError::Poisoned(e)) => {
                    if let State::Open(o) = &*e.into_inner() {
                        return Ok(o.clone());
                    }
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(crate::remote::refuse_wait());
                }
            }
        } else if let State::Open(o) = &*live.state.read_or_recover() {
            return Ok(o.clone());
        }
        let mut st = if local_only {
            match live.state.try_write() {
                Ok(st) => st,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    return Err(crate::remote::refuse_wait());
                }
            }
        } else {
            live.state.write_or_recover()
        };
        match &*st {
            State::Open(o) => return Ok(o.clone()),
            State::Failed(when, msg) if when.elapsed() < RETRY_AFTER => {
                return Err(Error::Io(io::Error::other(msg.clone())));
            }
            _ => {}
        }
        match self.do_open() {
            Ok(o) => {
                let o = Arc::new(o);
                *st = State::Open(o.clone());
                drop(st);
                if !live.registered.swap(true, Ordering::Relaxed) {
                    let weak = Arc::downgrade(&self.live);
                    membudget::register(weak);
                }
                membudget::maybe_reclaim();
                Ok(o)
            }
            // it needs the network, which local-only mode refused: not a
            // failure, it is opened again where waiting is fine
            Err(e) if crate::remote::needed_network() => Err(e),
            Err(e) => {
                crate::log!("apkgdb: failed to open package {}: {e}", self.name);
                *st = State::Failed(Instant::now(), e.to_string());
                Err(e)
            }
        }
    }

    fn do_open(&self) -> Result<Opened> {
        let image = if self.unsigned {
            let f = std::fs::File::open(&self.local)?;
            let len = f.metadata()?.len();
            Image::Local(Arc::new(LocalImage {
                file: crate::remote::pio::PFile::new(f),
                len,
            }))
        } else {
            Image::Remote(Arc::new(RemoteFile::open(
                self.net.clone(),
                &self.url,
                &self.local,
                &self.header,
                &self.sig,
                Some(&self.meta),
                &self.hash,
                self.size,
            )?))
        };
        let mut dev = PkgDevice {
            image: image.clone(),
            pos: 0,
        };
        let sq = Squashfs::open(&mut dev).map_err(Error::fs)?;
        let meta = meta::Meta::new(sq.superblock());
        let root = meta.inode(&image, meta.root_ref)?;
        let mut nodes = Nodes::default();
        nodes.refs.insert(1, meta.root_ref);
        let tables = match &image {
            Image::Remote(r) => r.mem_size(),
            Image::Local(_) => 0,
        };
        Ok(Opened {
            _base: Charge::new(OPEN_BYTES + tables),
            image,
            root_n: root.number,
            nodes: RwLock::new(nodes),
            files: RwLock::new(Lru::new(CACHED_FILES)),
            meta,
        })
    }

    /// Bytes charged to the memory budget by this package (if open).
    #[cfg(test)]
    fn charged(&self) -> usize {
        self.live.try_opened().map_or(0, |o| o.charged())
    }

    /// Download and verify the whole package into the local cache.
    pub fn fetch_all(&self) -> Result<()> {
        match &self.opened()?.image {
            Image::Remote(r) => r.fetch_all(),
            Image::Local(_) => Ok(()),
        }
    }

    // ---- path API -------------------------------------------------------

    /// Attributes of the node at `path`.
    pub fn stat(&self, path: &str) -> Result<Attr> {
        let o = self.opened()?;
        let ino = o.ino_of_path(path)?;
        o.node_attr(ino)
    }

    /// List the directory at `path` (without `.`/`..`).
    pub fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let o = self.opened()?;
        let ino = o.ino_of_path(path)?;
        o.node_readdir(ino).map(|v| v.as_ref().clone())
    }

    /// Target of the symlink at `path`.
    pub fn read_link(&self, path: &str) -> Result<String> {
        let o = self.opened()?;
        let ino = o.ino_of_path(path)?;
        o.readlink(ino)
    }

    /// Read from the regular file at `path`.
    pub fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let o = self.opened()?;
        let ino = o.ino_of_path(path)?;
        o.read(ino, offset, buf)
    }

    /// Read a whole regular file.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let o = self.opened()?;
        let ino = o.ino_of_path(path)?;
        let a = o.node_attr(ino)?;
        if a.kind != FileKind::File {
            return Err(Error::Invalid(format!("{path} is not a regular file")));
        }
        let mut buf = vec![0u8; a.size as usize];
        let n = o.read(ino, 0, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    // ---- node API (local inode numbers) ----------------------------------

    /// Attributes of local node `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_attr(&self, ino: u32) -> Result<Attr> {
        self.opened()?.node_attr(ino)
    }

    /// Look `name` up in directory node `parent`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_lookup(&self, parent: u32, name: &str) -> Result<Attr> {
        self.opened()?.node_lookup(parent, name)
    }

    /// Entries of directory node `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_readdir(&self, ino: u32) -> Result<Arc<Vec<DirEntry>>> {
        self.opened()?.node_readdir(ino)
    }

    /// Symlink target of node `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_readlink(&self, ino: u32) -> Result<String> {
        self.opened()?.readlink(ino)
    }

    /// Read file node `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_read(&self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize> {
        self.opened()?.read(ino, offset, buf)
    }
}

impl Opened {
    fn to_local(&self, n: u32) -> u32 {
        if n == self.root_n {
            1
        } else if n == 1 {
            self.root_n
        } else {
            n
        }
    }

    #[cfg(test)]
    /// Bytes charged to the memory budget: tables, listings and caches.
    fn charged(&self) -> usize {
        self._base.get()
            + self.nodes.read_or_recover().charge.get()
            + self.files.read_or_recover().charged()
            + self.meta.charged()
    }

    /// Release cached blocks and inodes, least recently used first, until
    /// `want` bytes are released (see [`membudget::Reclaim::shrink`]).
    /// Tables and listings stay: they go when the package is closed.
    fn shrink(&self, want: usize) -> usize {
        let mut freed = self.meta.shrink(want);
        if freed < want {
            freed += self.files.write_or_recover().shrink(want - freed);
        }
        freed
    }

    /// Find a node never seen through lookup/readdir (e.g. one the kernel
    /// learned from a previous process, or before the package was closed
    /// and reopened) by walking the tree. Every directory listed on the
    /// way is cached.
    fn discover(&self, ino: u32) -> Result<()> {
        let mut queue = std::collections::VecDeque::from([1u32]);
        while let Some(dir) = queue.pop_front() {
            for e in self.node_readdir(dir)?.iter() {
                if e.ino == ino {
                    return Ok(());
                }
                if e.kind == FileKind::Dir {
                    queue.push_back(e.ino);
                }
            }
        }
        Err(Error::NotFound)
    }

    /// Local inode of the node at `path`, walking the cached (indexed)
    /// directory listings. `.` and empty components are skipped; like the
    /// squashfs path walk, `..` and symlinks are not interpreted.
    fn ino_of_path(&self, path: &str) -> Result<u32> {
        let mut parts = path.split('/').filter(|s| !s.is_empty() && *s != ".");
        let mut ino = 1;
        // the directories on the way are usually listed already: walk them
        // under one read lock, without touching their reference counts
        {
            let nodes = self.nodes.read_or_recover();
            while let Some(d) = nodes.dirs.get(&ino) {
                let Some(part) = parts.next() else {
                    return Ok(ino);
                };
                ino = d.find(part).ok_or(Error::NotFound)?.ino;
            }
        }
        // `ino` is not listed yet: list it (and what follows) the slow way
        let Some(first) = parts.next() else {
            return Ok(ino);
        };
        ino = self.dir(ino)?.find(first).ok_or(Error::NotFound)?.ino;
        for part in parts {
            ino = self.dir(ino)?.find(part).ok_or(Error::NotFound)?.ino;
        }
        Ok(ino)
    }

    /// squashfs inode reference of node `ino`.
    fn inode_ref(&self, ino: u32) -> Result<u64> {
        if let Some(r) = self.nodes.read_or_recover().refs.get(&ino) {
            return Ok(*r);
        }
        // never listed: find it (listing every directory on the way)
        self.discover(ino)?;
        let r = self.nodes.read_or_recover().refs.get(&ino).copied();
        r.ok_or(Error::NotFound)
    }

    /// Decode inode `ino`, caching its attributes.
    fn inode(&self, ino: u32) -> Result<(Attr, meta::Inode)> {
        let r = self.inode_ref(ino)?;
        let i = self.meta.inode(&self.image, r)?;
        let a = Attr {
            ino: self.to_local(i.number),
            kind: FileKind::from_entry(i.kind),
            perm: i.perm,
            uid: i.uid,
            gid: i.gid,
            mtime: i.mtime,
            size: i.size,
        };
        {
            let mut nodes = self.nodes.write_or_recover();
            if nodes.attrs.insert(ino, a.clone()).is_none() {
                nodes.charge.add(ATTR_BYTES);
            }
        }
        membudget::maybe_reclaim();
        Ok((a, i))
    }

    fn node_attr(&self, ino: u32) -> Result<Attr> {
        if let Some(a) = self.nodes.read_or_recover().attrs.get(&ino) {
            return Ok(a.clone());
        }
        Ok(self.inode(ino)?.0)
    }

    fn node_readdir(&self, ino: u32) -> Result<Arc<Vec<DirEntry>>> {
        Ok(self.dir(ino)?.list.clone())
    }

    /// Listing of directory node `ino`, cached with its name index.
    fn dir(&self, ino: u32) -> Result<Arc<Dir>> {
        if let Some(d) = self.nodes.read_or_recover().dirs.get(&ino) {
            return Ok(d.clone());
        }
        let (_, inode) = self.inode(ino)?;
        let raw = self.meta.list(&self.image, &inode)?;
        let mut refs = Vec::with_capacity(raw.len());
        let list: Vec<DirEntry> = raw
            .into_iter()
            .map(|e| {
                let ino = self.to_local(e.number);
                refs.push((ino, e.inode_ref));
                DirEntry {
                    ino,
                    kind: FileKind::from_entry(e.kind),
                    name: e.name,
                }
            })
            .collect();
        let dir = Arc::new(Dir::new(list));
        let weight = DIR_BYTES
            + dir
                .list
                .iter()
                .map(|e| ENTRY_BYTES + e.name.len())
                .sum::<usize>();
        let dir = {
            let mut nodes = self.nodes.write_or_recover();
            for (ino, r) in refs {
                nodes.refs.entry(ino).or_insert(r);
            }
            // another thread may have listed it meanwhile: keep the first
            match nodes.dirs.entry(ino) {
                std::collections::hash_map::Entry::Occupied(e) => e.get().clone(),
                std::collections::hash_map::Entry::Vacant(e) => {
                    let d = e.insert(dir).clone();
                    nodes.charge.add(weight);
                    d
                }
            }
        };
        membudget::maybe_reclaim();
        Ok(dir)
    }

    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    fn node_lookup(&self, parent: u32, name: &str) -> Result<Attr> {
        let ino = self.dir(parent)?.find(name).ok_or(Error::NotFound)?.ino;
        self.node_attr(ino)
    }

    fn readlink(&self, ino: u32) -> Result<String> {
        let r = self.inode_ref(ino)?;
        self.meta.symlink(&self.image, r)
    }

    /// Read from file node `ino`.
    fn read(&self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let cached = self.files.read_or_recover().get(ino);
        let f = match cached {
            Some(f) => f,
            None => {
                let r = self.inode_ref(ino)?;
                let f = self.meta.file(&self.image, r)?;
                let w = f.mem_size();
                let f = self.files.write_or_recover().insert(ino, f, w);
                membudget::maybe_reclaim();
                f
            }
        };
        self.meta.read(&self.image, &f, offset, buf)
    }
}

/// Reading of a squashfs image by inode reference.
///
/// `fstool` (0.5) resolves nodes by path only: every stat or file open
/// re-walks the path from the root, decompressing every directory listing
/// on the way (stat'ing each entry of a large directory is quadratic), and
/// its file handles borrow the device mutably, so they can neither be
/// shared between threads nor share decompressed fragment blocks. This
/// reads the same on-disk structures directly: listed entries keep their
/// inode reference, so an entry is one inode decode away, and decompressed
/// metadata and data blocks are kept in bounded caches shared by every
/// reader of the package. `fstool` still decodes and validates the
/// superblock. Results are the same as `Squashfs::list_path`,
/// `inode_meta`, `read_symlink` and file reads (the tests compare them).
mod meta {
    use super::{ENTRY_OVERHEAD, Image, Lru, RwLock};
    use crate::error::{Error, Result};
    use crate::membudget;
    use crate::sync::RwLockExt as _;
    use fstool::compression::Algo;
    use fstool::fs::EntryKind;
    use fstool::fs::squashfs::{Compression, Superblock};
    use std::sync::{Arc, OnceLock};

    /// Largest uncompressed metadata block.
    const METABLOCK: usize = 8192;
    /// Decompressed metadata blocks kept per package (8 KiB each).
    const CACHED_METABLOCKS: usize = 256;
    /// Memory for the decompressed data (and fragment) blocks kept per
    /// package; the number of blocks is this divided by the block size.
    const DATA_CACHE: usize = 8 << 20;
    /// Fewest data blocks kept, whatever the block size.
    const DATA_CACHE_MIN: usize = 4;
    /// Absolute bound on the block list of one file (as fstool's).
    const MAX_BLOCKS: u64 = 16 << 20;
    /// Bit of a block or fragment size word: stored uncompressed.
    const UNCOMPRESSED: u32 = 1 << 24;

    fn bad(m: impl Into<String>) -> Error {
        Error::Squashfs(format!("squashfs: {}", m.into()))
    }

    fn le16(b: &[u8], at: usize) -> u16 {
        u16::from_le_bytes([b[at], b[at + 1]])
    }

    fn le32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(b[at..at + 4].try_into().expect("4 bytes"))
    }

    fn le64(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().expect("8 bytes"))
    }

    /// Fill `buf` from the image at `offset`.
    fn read_exact(img: &Image, offset: u64, buf: &mut [u8]) -> Result<()> {
        if img.read_at(offset, buf)? != buf.len() {
            return Err(bad(format!(
                "{} bytes at {offset} are past the end of the image",
                buf.len()
            )));
        }
        Ok(())
    }

    /// Kind of a squashfs inode type (basic or extended).
    fn kind(t: u16) -> EntryKind {
        match t {
            1 | 8 => EntryKind::Dir,
            2 | 9 => EntryKind::Regular,
            3 | 10 => EntryKind::Symlink,
            4 | 11 => EntryKind::Block,
            5 | 12 => EntryKind::Char,
            6 | 13 => EntryKind::Fifo,
            7 | 14 => EntryKind::Socket,
            _ => EntryKind::Unknown,
        }
    }

    /// A decoded inode: what an [`Attr`](super::Attr) needs, and where a
    /// directory's listing is.
    pub(super) struct Inode {
        pub kind: EntryKind,
        pub perm: u16,
        pub uid: u32,
        pub gid: u32,
        pub mtime: u32,
        pub number: u32,
        pub size: u64,
        /// Directories: (block, offset, length) of the listing in the
        /// directory table.
        listing: Option<(u32, u16, u32)>,
    }

    /// A directory entry with its inode reference.
    pub(super) struct Entry {
        pub name: String,
        pub number: u32,
        pub kind: EntryKind,
        pub inode_ref: u64,
    }

    /// Where a regular file's data is.
    pub(super) struct File {
        size: u64,
        /// Size word of each full block (the last one may be partial when
        /// there is no fragment).
        blocks: Vec<u32>,
        /// Image offset of each block.
        offsets: Vec<u64>,
        /// Where the tail is: (image offset and size word of its fragment
        /// block, offset in that block), looked up once when decoded.
        fragment: Option<(u64, u32, u32)>,
    }

    impl File {
        /// Estimated memory held, for the budget.
        pub fn mem_size(&self) -> usize {
            std::mem::size_of::<File>()
                + self.blocks.capacity() * 4
                + self.offsets.capacity() * 8
                + ENTRY_OVERHEAD
        }
    }

    struct Block {
        data: Vec<u8>,
        /// Size on disk, header included: the next block follows.
        on_disk: u64,
    }

    pub(super) struct Meta {
        algo: Option<Algo>,
        block_size: u32,
        inode_table: u64,
        dir_table: u64,
        id_table: u64,
        id_count: u16,
        fragment_table: u64,
        fragment_count: u32,
        pub root_ref: u64,
        ids: OnceLock<Vec<u32>>,
        /// Metadata blocks by absolute offset.
        metablocks: RwLock<Lru<u64, Block>>,
        /// Decompressed data and fragment blocks by absolute offset.
        data: RwLock<Lru<u64, Vec<u8>>>,
    }

    /// Read position in a metadata table.
    struct Cursor {
        /// Absolute offset of the current block.
        block: u64,
        /// Offset in its uncompressed data.
        off: usize,
    }

    impl Meta {
        pub fn new(sb: &Superblock) -> Meta {
            let algo = match sb.compression {
                // squashfs "gzip" is zlib framing
                Compression::Gzip => Some(Algo::Zlib),
                Compression::Lzma => Some(Algo::Lzma),
                Compression::Lzo => Some(Algo::Lzo),
                Compression::Xz => Some(Algo::Xz),
                Compression::Lz4 => Some(Algo::Lz4),
                Compression::Zstd => Some(Algo::Zstd),
                Compression::Unknown(_) => None,
            };
            // fstool validated it: a power of two in 4 KiB..=1 MiB
            let blocks = (DATA_CACHE / sb.block_size.max(1) as usize).max(DATA_CACHE_MIN);
            Meta {
                algo,
                block_size: sb.block_size,
                inode_table: sb.inode_table_start,
                dir_table: sb.directory_table_start,
                id_table: sb.id_table_start,
                id_count: sb.id_count,
                fragment_table: sb.fragment_table_start,
                fragment_count: sb.fragment_count,
                root_ref: sb.root_inode,
                ids: OnceLock::new(),
                metablocks: RwLock::new(Lru::new(CACHED_METABLOCKS)),
                data: RwLock::new(Lru::new(blocks)),
            }
        }

        /// Bound the caches to `meta` metadata and `data` data blocks.
        #[cfg(test)]
        pub fn set_caps(&self, meta: usize, data: usize) {
            self.metablocks.write_or_recover().cap = meta;
            self.data.write_or_recover().cap = data;
        }

        /// Number of cached metadata and data blocks.
        #[cfg(test)]
        pub fn cached(&self) -> (usize, usize) {
            (
                self.metablocks.read_or_recover().map.len(),
                self.data.read_or_recover().map.len(),
            )
        }

        #[cfg(test)]
        /// Bytes charged by the caches.
        pub fn charged(&self) -> usize {
            self.metablocks.read_or_recover().charged() + self.data.read_or_recover().charged()
        }

        /// The caches' charges are the sums of their entries' weights.
        #[cfg(test)]
        pub fn check(&self) {
            self.metablocks.read_or_recover().check();
            self.data.read_or_recover().check();
        }

        /// Evict cached blocks, least recently used first (data blocks
        /// before metadata), until `want` bytes are released; returns the
        /// bytes released.
        pub fn shrink(&self, want: usize) -> usize {
            let mut freed = self.data.write_or_recover().shrink(want);
            if freed < want {
                freed += self.metablocks.write_or_recover().shrink(want - freed);
            }
            freed
        }

        /// Drop the cached blocks.
        pub fn clear(&self) {
            self.metablocks.write_or_recover().clear();
            self.data.write_or_recover().clear();
        }

        fn decompress(&self, raw: Vec<u8>, compressed: bool, max: usize) -> Result<Vec<u8>> {
            if !compressed {
                return Ok(raw);
            }
            let algo = self.algo.ok_or_else(|| bad("unknown compressor"))?;
            fstool::compression::decompress(algo, &raw, max).map_err(Error::fs)
        }

        fn metablock(&self, img: &Image, at: u64) -> Result<Arc<Block>> {
            if let Some(b) = self.metablocks.read_or_recover().get(at) {
                return Ok(b);
            }
            let mut hdr = [0u8; 2];
            read_exact(img, at, &mut hdr)?;
            let hdr = u16::from_le_bytes(hdr);
            let len = usize::from(hdr & 0x7fff);
            if len == 0 || len > METABLOCK {
                return Err(bad(format!("metadata block at {at} has size {len}")));
            }
            let mut raw = vec![0u8; len];
            read_exact(img, at + 2, &mut raw)?;
            let data = self.decompress(raw, hdr & 0x8000 == 0, METABLOCK)?;
            if data.len() > METABLOCK {
                return Err(bad(format!("metadata block at {at} is too large")));
            }
            let w = data.capacity() + ENTRY_OVERHEAD;
            let b = Block {
                data,
                on_disk: 2 + len as u64,
            };
            let b = self.metablocks.write_or_recover().insert(at, b, w);
            membudget::maybe_reclaim();
            Ok(b)
        }

        /// Read `n` bytes at `c`, advancing it across blocks.
        fn take(&self, img: &Image, c: &mut Cursor, n: usize) -> Result<Vec<u8>> {
            let mut out = Vec::with_capacity(n.min(1 << 16));
            while out.len() < n {
                // copy from a cached block under the read lock (no
                // reference count to bounce between parallel readers),
                // else load it
                let step = |b: &Arc<Block>, out: &mut Vec<u8>, c: &mut Cursor| {
                    if c.off > b.data.len() {
                        return Err(bad("metadata offset past its block"));
                    }
                    if c.off == b.data.len() {
                        c.block = c
                            .block
                            .checked_add(b.on_disk)
                            .ok_or_else(|| bad("metadata offset overflow"))?;
                        c.off = 0;
                        return Ok(());
                    }
                    let k = (n - out.len()).min(b.data.len() - c.off);
                    out.extend_from_slice(&b.data[c.off..c.off + k]);
                    c.off += k;
                    Ok(())
                };
                let cached = self
                    .metablocks
                    .read_or_recover()
                    .with(c.block, |b| step(b, &mut out, c));
                match cached {
                    Some(r) => r?,
                    None => step(&self.metablock(img, c.block)?, &mut out, c)?,
                }
            }
            Ok(out)
        }

        fn ids(&self, img: &Image) -> Result<&[u32]> {
            if let Some(v) = self.ids.get() {
                return Ok(v);
            }
            let mut v = Vec::with_capacity(usize::from(self.id_count));
            if self.id_count > 0 && self.id_table != u64::MAX {
                let n = usize::from(self.id_count);
                let blocks = (n * 4).div_ceil(METABLOCK);
                let mut locs = vec![0u8; blocks * 8];
                read_exact(img, self.id_table, &mut locs)?;
                for i in 0..blocks {
                    let mut c = Cursor {
                        block: le64(&locs, i * 8),
                        off: 0,
                    };
                    let want = (n - v.len()).min(METABLOCK / 4);
                    let b = self.take(img, &mut c, want * 4)?;
                    v.extend((0..want).map(|j| le32(&b, j * 4)));
                }
            }
            Ok(self.ids.get_or_init(|| v))
        }

        fn cursor(table: u64, block: u64, off: u16) -> Result<Cursor> {
            Ok(Cursor {
                block: table
                    .checked_add(block)
                    .ok_or_else(|| bad("metadata reference overflow"))?,
                off: usize::from(off),
            })
        }

        /// Cursor on the inode at reference `r` (block << 16 | offset),
        /// and its 16-byte common header.
        fn header(&self, img: &Image, r: u64) -> Result<(Cursor, Vec<u8>)> {
            let mut c = Self::cursor(self.inode_table, r >> 16, (r & 0xffff) as u16)?;
            let h = self.take(img, &mut c, 16)?;
            Ok((c, h))
        }

        /// Decode the inode at reference `r`.
        pub fn inode(&self, img: &Image, r: u64) -> Result<Inode> {
            let (mut c, h) = self.header(img, r)?;
            let t = le16(&h, 0);
            let ids = self.ids(img)?;
            let id = |i: u16| ids.get(usize::from(i)).copied().unwrap_or(0);
            let mut listing = None;
            let size = match t {
                1 => {
                    let b = self.take(img, &mut c, 16)?;
                    let size = u32::from(le16(&b, 8)).saturating_sub(3);
                    listing = Some((le32(&b, 0), le16(&b, 10), size));
                    u64::from(size)
                }
                8 => {
                    let b = self.take(img, &mut c, 24)?;
                    let size = le32(&b, 4).saturating_sub(3);
                    listing = Some((le32(&b, 8), le16(&b, 18), size));
                    u64::from(size)
                }
                2 => u64::from(le32(&self.take(img, &mut c, 16)?, 12)),
                9 => le64(&self.take(img, &mut c, 16)?, 8),
                3 | 10 => u64::from(self.symlink_len(img, &mut c)?),
                4..=7 | 11..=14 => 0,
                _ => return Err(bad(format!("unknown inode type {t}"))),
            };
            Ok(Inode {
                kind: kind(t),
                perm: le16(&h, 2),
                uid: id(le16(&h, 4)),
                gid: id(le16(&h, 6)),
                mtime: le32(&h, 8),
                number: le32(&h, 12),
                size,
                listing,
            })
        }

        fn symlink_len(&self, img: &Image, c: &mut Cursor) -> Result<u32> {
            let n = le32(&self.take(img, c, 8)?, 4);
            if n > 65535 {
                return Err(bad(format!("symlink target size {n}")));
            }
            Ok(n)
        }

        /// Target of the symlink inode at reference `r`.
        pub fn symlink(&self, img: &Image, r: u64) -> Result<String> {
            let (mut c, h) = self.header(img, r)?;
            if !matches!(le16(&h, 0), 3 | 10) {
                return Err(Error::Invalid("not a symlink".into()));
            }
            let n = self.symlink_len(img, &mut c)?;
            String::from_utf8(self.take(img, &mut c, n as usize)?)
                .map_err(|e| bad(format!("symlink target is not utf-8: {e}")))
        }

        /// Entries of directory inode `dir`.
        pub fn list(&self, img: &Image, dir: &Inode) -> Result<Vec<Entry>> {
            let Some((block, off, size)) = dir.listing else {
                return Err(bad("not a directory"));
            };
            let mut c = Self::cursor(self.dir_table, u64::from(block), off)?;
            let mut left = size as usize;
            let mut out = Vec::new();
            while left >= 12 {
                let h = self.take(img, &mut c, 12)?;
                left -= 12;
                let count = u64::from(le32(&h, 0)) + 1;
                let start = u64::from(le32(&h, 4));
                let base = le32(&h, 8);
                for _ in 0..count {
                    if left < 8 {
                        return Err(bad("directory listing truncated"));
                    }
                    let e = self.take(img, &mut c, 8)?;
                    left -= 8;
                    let name_len = usize::from(le16(&e, 6)) + 1;
                    if left < name_len {
                        return Err(bad("directory entry name truncated"));
                    }
                    let name = String::from_utf8(self.take(img, &mut c, name_len)?)
                        .map_err(|e| bad(format!("directory name not utf-8: {e}")))?;
                    left -= name_len;
                    out.push(Entry {
                        name,
                        number: (i64::from(base) + i64::from(le16(&e, 2) as i16)) as u32,
                        kind: kind(le16(&e, 4)),
                        inode_ref: start << 16 | u64::from(le16(&e, 0)),
                    });
                }
            }
            Ok(out)
        }

        /// Decode the regular file inode at reference `r`.
        pub fn file(&self, img: &Image, r: u64) -> Result<File> {
            let (mut c, h) = self.header(img, r)?;
            let (start, size, frag, frag_off) = match le16(&h, 0) {
                2 => {
                    let b = self.take(img, &mut c, 16)?;
                    let size = u64::from(le32(&b, 12));
                    (u64::from(le32(&b, 0)), size, le32(&b, 4), le32(&b, 8))
                }
                9 => {
                    let b = self.take(img, &mut c, 40)?;
                    (le64(&b, 0), le64(&b, 8), le32(&b, 28), le32(&b, 32))
                }
                _ => return Err(Error::Invalid("not a regular file".into())),
            };
            let bs = u64::from(self.block_size);
            let fragment = match frag {
                u32::MAX => None,
                _ => {
                    let (at, word) = self.fragment(img, frag)?;
                    Some((at, word, frag_off))
                }
            };
            let n = if fragment.is_some() {
                size / bs
            } else {
                size.div_ceil(bs)
            };
            // each size word is 4 bytes of the image
            if n > MAX_BLOCKS || n > img.data_len() / 4 {
                return Err(bad(format!("file inode with {n} blocks")));
            }
            let raw = self.take(img, &mut c, n as usize * 4)?;
            let blocks: Vec<u32> = (0..n as usize).map(|i| le32(&raw, i * 4)).collect();
            let mut offsets = Vec::with_capacity(blocks.len());
            let mut at = start;
            for w in &blocks {
                offsets.push(at);
                at = at.saturating_add(u64::from(w & 0x00ff_ffff));
            }
            Ok(File {
                size,
                blocks,
                offsets,
                fragment,
            })
        }

        /// A decompressed data or fragment block, cached.
        fn data_block(&self, img: &Image, at: u64, word: u32) -> Result<Arc<Vec<u8>>> {
            if let Some(b) = self.data.read_or_recover().get(at) {
                return Ok(b);
            }
            let len = word & 0x00ff_ffff;
            if len > self.block_size {
                return Err(bad(format!("data block at {at} has size {len}")));
            }
            let mut raw = vec![0u8; len as usize];
            read_exact(img, at, &mut raw)?;
            let data = self.decompress(raw, word & UNCOMPRESSED == 0, self.block_size as usize)?;
            let w = data.capacity() + ENTRY_OVERHEAD;
            let b = self.data.write_or_recover().insert(at, data, w);
            membudget::maybe_reclaim();
            Ok(b)
        }

        /// Run `f` on the decompressed data or fragment block at `at`:
        /// under the cache's read lock when it is cached, else once loaded.
        fn with_block<R>(
            &self,
            img: &Image,
            at: u64,
            word: u32,
            f: impl FnOnce(&[u8]) -> Result<R>,
        ) -> Result<R> {
            let mut f = Some(f);
            let cached = self
                .data
                .read_or_recover()
                .with(at, |b| (f.take().expect("called once"))(b));
            match cached {
                Some(r) => r,
                None => (f.take().expect("not called"))(&self.data_block(img, at, word)?),
            }
        }

        /// Where the fragment block `idx` is: (offset, size word).
        fn fragment(&self, img: &Image, idx: u32) -> Result<(u64, u32)> {
            if idx >= self.fragment_count {
                return Err(bad(format!("fragment {idx} of {}", self.fragment_count)));
            }
            let mut loc = [0u8; 8];
            let at = self
                .fragment_table
                .checked_add(8 * u64::from(idx / 512))
                .ok_or_else(|| bad("fragment table overflow"))?;
            read_exact(img, at, &mut loc)?;
            let mut c = Cursor {
                block: u64::from_le_bytes(loc),
                off: (idx % 512) as usize * 16,
            };
            let e = self.take(img, &mut c, 16)?;
            Ok((le64(&e, 0), le32(&e, 8)))
        }

        /// Read from `f` at `offset`; short only at the end of the file.
        pub fn read(&self, img: &Image, f: &File, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let bs = u64::from(self.block_size);
            let mut done = 0;
            while done < buf.len() {
                let pos = offset + done as u64;
                if pos >= f.size {
                    break;
                }
                let idx = pos / bs;
                let out = &mut buf[done..];
                // copy what this block holds of the file at `pos`, starting
                // at `start` in the block
                let left = f.size - pos;
                let copy = |data: &[u8], start: usize, out: &mut [u8]| {
                    let end = (data.len() as u64).min(start as u64 + left) as usize;
                    let n = (end - start).min(out.len());
                    out[..n].copy_from_slice(&data[start..start + n]);
                    Ok(n)
                };
                let n = if idx < f.blocks.len() as u64 {
                    let i = idx as usize;
                    let len = (f.size - idx * bs).min(bs) as usize;
                    let start = (pos - idx * bs) as usize;
                    let word = f.blocks[i];
                    if word & 0x00ff_ffff == 0 {
                        // sparse: zeros
                        let n = (len - start).min(out.len());
                        out[..n].fill(0);
                        n
                    } else {
                        self.with_block(img, f.offsets[i], word, |b| {
                            if b.len() < len {
                                return Err(bad(format!("data block {i} decompressed short")));
                            }
                            copy(b, start, out)
                        })?
                    }
                } else {
                    let Some((at, word, off)) = f.fragment else {
                        return Err(bad("file data past its blocks"));
                    };
                    let tail = f.size - f.blocks.len() as u64 * bs;
                    let start = off as usize + (pos - f.blocks.len() as u64 * bs) as usize;
                    self.with_block(img, at, word, |b| {
                        if u64::from(off) + tail > b.len() as u64 {
                            return Err(bad("fragment tail past its block"));
                        }
                        copy(b, start, out)
                    })?
                };
                done += n;
            }
            Ok(done)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fstool::fs::FileSource;
    use fstool::fs::squashfs::{EntryMeta, FormatOpts};

    /// Content of test file `i`: `len` bytes, different for every file and
    /// offset, compressible enough to use several compressed blocks.
    fn content(i: usize, len: usize) -> Vec<u8> {
        (0..len)
            .map(|j| ((j / 7) as u8).wrapping_mul(31) ^ (i as u8).wrapping_add((j % 251) as u8))
            .collect()
    }

    /// `(path, content)` of the files in the test image.
    fn files() -> Vec<(String, Vec<u8>)> {
        let mut v = vec![
            ("/big".to_string(), content(1000, 700_000)),
            ("/mid".to_string(), content(1001, 140_000)),
            // whole blocks only, no fragment
            ("/exact".to_string(), content(1002, 2 << 17)),
            // zero blocks (may be stored sparse)
            ("/zeros".to_string(), vec![0; (3 << 17) + 5]),
            ("/empty".to_string(), Vec::new()),
        ];
        for i in 0..40 {
            v.push((format!("/many/f{i:02}"), content(i, 100 + i * 997)));
        }
        v
    }

    /// An unsigned package over a squashfs image built with fstool.
    fn package(name: &str) -> (Package, PathBuf) {
        let dir = std::env::temp_dir().join(format!("apkg-pkg-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("img.squashfs");
        let _ = std::fs::remove_file(&path);
        let mut dev = fstool::block::FileBackend::create(&path, 4 << 20).unwrap();
        let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
        let m = |mode, uid, mtime| EntryMeta {
            mode,
            uid,
            gid: uid + 1,
            mtime,
        };
        sq.create_dir(&mut dev, "/many", m(0o750, 7, 1234), Vec::new())
            .unwrap();
        for (i, (p, c)) in files().into_iter().enumerate() {
            let src = FileSource::Reader {
                reader: Box::new(std::io::Cursor::new(c.clone())),
                len: c.len() as u64,
            };
            sq.create_file(&mut dev, &p, src, m(0o644, i as u32, i as u32), Vec::new())
                .unwrap();
        }
        sq.create_symlink(&mut dev, "/many/link", "f01", m(0o777, 0, 5), Vec::new())
            .unwrap();
        sq.flush(&mut dev).unwrap();
        drop(dev);
        let size = std::fs::metadata(&path).unwrap().len();
        let p = Package::new_unsigned(
            "test.pkg.core.1.linux.amd64".into(),
            [0; 32],
            path.clone(),
            size,
            100,
            crate::osarch::ArchOs::parse("linux.amd64").unwrap(),
            Arc::new(Net::new(None, true)),
        );
        (p, dir)
    }

    #[test]
    fn local_only_does_not_wait_for_an_opening_package() {
        let (p, dir) = package("localonly");
        // being opened (or closed) by another thread: not waited for, and
        // not remembered as a failure
        {
            let _opening = p.live.state.write().unwrap();
            assert!(crate::remote::local_only(|| p.stat("/big").is_err()).is_none());
        }
        assert!(matches!(*p.live.state.read().unwrap(), State::Closed));
        // free: opened and answered from the local image
        let a = crate::remote::local_only(|| p.stat("/big").unwrap()).unwrap();
        assert_eq!(a.size, 700_000);
        {
            let _closing = p.live.state.write().unwrap();
            assert!(crate::remote::local_only(|| p.stat("/big").is_err()).is_none());
        }
        assert_eq!(
            crate::remote::local_only(|| p.read_file("/mid").unwrap()),
            Some(content(1001, 140_000))
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wrong_kind_is_einval() {
        let (p, dir) = package("kind");
        // readlink(2) of a directory or a file, read of a directory: EINVAL
        for path in ["/many", "/big", "/"] {
            assert_eq!(p.read_link(path).unwrap_err().errno(), 22, "{path}");
        }
        let mut buf = [0u8; 16];
        assert_eq!(p.read_at("/many", 0, &mut buf).unwrap_err().errno(), 22);
        let many = p.stat("/many").unwrap().ino;
        assert_eq!(p.node_readlink(many).unwrap_err().errno(), 22);
        assert_eq!(p.read_link("/many/link").unwrap(), "f01");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_attrs_and_listings_match_the_image() {
        let (p, dir) = package("match");
        let mut dev = PkgDevice {
            image: p.opened().unwrap().image.clone(),
            pos: 0,
        };
        let sq = Squashfs::open(&mut dev).unwrap();
        for (path, c) in files() {
            assert_eq!(p.read_file(&path).unwrap(), c, "{path}");
            // unaligned reads, crossing blocks, in both directions
            let mut buf = vec![0u8; 70_000];
            for off in [c.len() / 2, 3, c.len().saturating_sub(10), 131_000, 0] {
                let n = p.read_at(&path, off as u64, &mut buf).unwrap();
                let want = &c[off.min(c.len())..(off + buf.len()).min(c.len())];
                assert_eq!(&buf[..n], want, "{path} at {off}");
            }
            assert_eq!(p.read_at(&path, c.len() as u64 + 1, &mut buf).unwrap(), 0);
            let a = p.stat(&path).unwrap();
            let m = sq.inode_meta(&mut dev, &path).unwrap();
            assert_eq!(
                (a.perm, a.uid, a.gid, a.mtime, a.size, a.kind),
                (m.mode, m.uid, m.gid, m.mtime, m.file_size, FileKind::File)
            );
        }
        // listings and attributes are fstool's, for every node
        for d in ["/", "/many"] {
            let ours = p.read_dir(d).unwrap();
            let theirs = sq.list_path(&mut dev, d).unwrap();
            assert_eq!(ours.len(), theirs.len());
            for (a, b) in ours.iter().zip(&theirs) {
                assert_eq!(a.name, b.name);
                assert_eq!(a.kind, FileKind::from_entry(b.kind));
                let path = format!("{}/{}", d.trim_end_matches('/'), a.name);
                let m = sq.inode_meta(&mut dev, &path).unwrap();
                let s = p.stat(&path).unwrap();
                assert_eq!(
                    (s.perm, s.uid, s.gid, s.mtime, s.size, s.kind),
                    (
                        m.mode,
                        m.uid,
                        m.gid,
                        m.mtime,
                        m.file_size,
                        FileKind::from_entry(m.kind)
                    ),
                    "{path}"
                );
                assert_eq!(s.ino, a.ino);
            }
        }
        let root = sq.inode_meta(&mut dev, "/").unwrap();
        let r = p.stat("/").unwrap();
        assert_eq!((r.perm, r.size), (root.mode, root.file_size));
        let l = p.read_dir("/many").unwrap();
        assert_eq!(l.len(), 41);
        let o = p.opened().unwrap();
        for e in &l {
            let a = o
                .node_lookup(o.ino_of_path("/many").unwrap(), &e.name)
                .unwrap();
            assert_eq!((a.ino, a.kind), (e.ino, e.kind));
            assert_eq!(p.stat(&format!("/many/{}", e.name)).unwrap(), a);
        }
        assert_eq!(p.read_link("/many/link").unwrap(), "f01");
        assert_eq!(p.stat("/many/link").unwrap().size, 3);
        assert_eq!(p.stat("/many").unwrap().perm, 0o750);
        assert_eq!(p.stat("/").unwrap().ino, 1);
        assert!(p.stat("/many/nope").unwrap_err().is_not_found());
        assert!(p.stat("/nope/f01").unwrap_err().is_not_found());
        assert!(p.read_file("/many").is_err());
        assert!(p.read_dir("/big").is_err());
        drop(o);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn caches_are_bounded_and_dropped_on_unload() {
        // what stays cached depends on the process-wide budget
        let _budget = crate::membudget::tests::budget_lock();
        let (p, dir) = package("bounded");
        let o = p.opened().unwrap();
        o.files.write_or_recover().cap = 3;
        o.meta.set_caps(2, 3);
        let all = files();
        for (path, c) in &all {
            assert_eq!(&p.read_file(path).unwrap(), c);
            assert!(o.files.write_or_recover().map.len() <= 3);
            let (m, d) = o.meta.cached();
            assert!(m <= 2 && d <= 3, "{m} {d}");
        }
        // the most recently used are kept
        let last = o.ino_of_path(&all[all.len() - 1].0).unwrap();
        assert!(o.files.write_or_recover().map.contains_key(&last));
        // unloading drops them even while someone holds the package open
        let future = SystemTime::now() + Duration::from_secs(60);
        assert!(p.unload_if_idle(future));
        assert!(o.files.write_or_recover().map.is_empty());
        assert_eq!(o.meta.cached(), (0, 0));
        assert!(!p.is_open());
        // and reading again reopens
        assert_eq!(p.read_file(&all[0].0).unwrap(), all[0].1);
        drop(o);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lru_evicts_the_least_recently_used() {
        let mut l: Lru<u32, u32> = Lru::new(3);
        for k in 0..3 {
            l.insert(k, k * 10, 1);
        }
        // touching 0 makes 1 the oldest
        assert_eq!(l.get(0).as_deref(), Some(&0));
        l.insert(3, 30, 1);
        assert!(l.get(1).is_none());
        assert_eq!(l.map.len(), 3);
        // inserting an existing key keeps the first value
        assert_eq!(*l.insert(3, 99, 1), 30);
        // a value in use survives eviction for its user
        let v = l.get(2).unwrap();
        l.insert(4, 40, 1);
        l.insert(5, 50, 1);
        l.insert(6, 60, 1);
        assert!(l.get(2).is_none());
        assert_eq!(*v, 20);
        assert_eq!(l.charged(), 3);
        l.clear();
        assert!(l.map.is_empty());
        assert_eq!(l.charged(), 0);
    }

    #[test]
    fn lru_shrinks_oldest_first_and_charges_its_entries() {
        let mut l: Lru<u32, u32> = Lru::new(10);
        for k in 0..5 {
            l.insert(k, k, 100 + k as usize);
        }
        assert_eq!(l.charged(), 510);
        // touch 0: 1 and 2 are now the oldest
        l.get(0);
        l.insert(9, 9, 1);
        assert_eq!(l.shrink(150), 101 + 102);
        assert!(l.get(1).is_none() && l.get(2).is_none() && l.get(0).is_some());
        l.check();
        // asking for more than held empties it
        assert_eq!(l.shrink(10_000), 100 + 103 + 104 + 1);
        assert!(l.map.is_empty());
        l.check();
        // dropping releases what is held: the charge balances (checked
        // by Charge itself; here, that nothing panics)
        l.insert(1, 1, 5);
        drop(l);
    }

    #[test]
    fn concurrent_reads_return_the_right_bytes() {
        let (p, dir) = package("concurrent");
        let o = p.opened().unwrap();
        o.files.write_or_recover().cap = 5;
        o.meta.set_caps(3, 2);
        let all = files();
        std::thread::scope(|s| {
            for t in 0..8usize {
                let (p, all) = (&p, &all);
                s.spawn(move || {
                    let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ t as u64;
                    let mut buf = vec![0u8; 40_000];
                    for _ in 0..300 {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        // half the threads share the big files
                        let i = if t % 2 == 0 {
                            (x % 2) as usize
                        } else {
                            (x % all.len() as u64) as usize
                        };
                        let (path, c) = &all[i];
                        let off = (x >> 8) as usize % c.len().max(1);
                        let len = ((x >> 40) as usize % buf.len()) + 1;
                        let ino = p.opened().unwrap().ino_of_path(path).unwrap();
                        let n = p.node_read(ino, off as u64, &mut buf[..len]).unwrap();
                        assert_eq!(&buf[..n], &c[off..(off + len).min(c.len())], "{path}");
                    }
                });
            }
        });
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Read every test file of `p` and check its bytes.
    fn read_all_files(p: &Package) {
        for (path, c) in files() {
            assert_eq!(p.read_file(&path).unwrap(), c, "{path}");
        }
    }

    #[test]
    fn charges_balance_with_what_is_cached() {
        // reclaiming by other tests must not get in the way
        let _budget = crate::membudget::tests::budget_lock();
        let (p, dir) = package("charges");
        read_all_files(&p);
        p.read_dir("/many").unwrap();
        let o = p.opened().unwrap();
        let nodes = o.nodes.read_or_recover().charge.get();
        assert!(nodes > 0);
        assert!(o.meta.charged() > 0 && o.files.read_or_recover().charged() > 0);
        assert_eq!(p.charged(), o.charged());
        o.files.read_or_recover().check();
        o.meta.check();
        // shrinking releases what it says, and the books still balance
        let before = o.charged();
        let freed = o.shrink(100_000);
        assert!(freed >= 100_000, "{freed}");
        assert_eq!(o.charged(), before - freed);
        o.files.read_or_recover().check();
        o.meta.check();
        // a full shrink leaves the tables and listings only
        o.shrink(usize::MAX);
        assert_eq!(o.charged(), o._base.get() + nodes);
        // closing drops the caches now, the rest with the last reference
        let future = SystemTime::now() + Duration::from_secs(60);
        read_all_files(&p);
        assert!(p.unload_if_idle(future));
        assert_eq!(o.meta.charged() + o.files.read_or_recover().charged(), 0);
        assert_eq!(p.charged(), 0);
        drop(o);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn over_budget_caches_shrink() {
        let _budget = crate::membudget::tests::budget_lock();
        let pkgs: Vec<(Package, PathBuf)> =
            (0..4).map(|i| package(&format!("budget{i}"))).collect();
        for (p, _) in &pkgs {
            read_all_files(p);
        }
        let held: usize = pkgs.iter().map(|p| p.0.charged()).sum();
        assert!(held > 4 << 20, "{held}");
        // a budget of a quarter of that: the coldest give their caches
        // back first
        crate::membudget::set_cache_budget(held as u64 / 4);
        let after: Vec<usize> = pkgs.iter().map(|p| p.0.charged()).collect();
        assert!(after.iter().sum::<usize>() <= held / 4, "{after:?}");
        assert!(after[0] < after[3], "{after:?}");
        // reading under a budget too small for anything stays correct
        crate::membudget::set_cache_budget(1);
        for (p, _) in &pkgs {
            read_all_files(p);
            let o = p.opened().unwrap();
            // whatever is cached is at most what the last miss brought
            assert!(o.meta.charged() + o.files.read_or_recover().charged() < 1 << 20);
        }
        for (_, dir) in pkgs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn closed_packages_reopen_with_the_same_nodes() {
        // reclaiming by other tests must not get in the way
        let _budget = crate::membudget::tests::budget_lock();
        let (p, dir) = package("reopen");
        let many = p.stat("/many").unwrap().ino;
        let f = p.node_lookup(many, "f07").unwrap();
        let live: &dyn crate::membudget::Reclaim = &*p.live;
        // used just now: kept; closed when idle long enough
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(!live.close_if_idle(now - 1));
        assert!(live.close_if_idle(now + 1));
        assert!(!p.is_open());
        // an inode number from before, never looked up since: found again
        assert_eq!(p.node_attr(f.ino).unwrap(), f);
        let mut buf = vec![0u8; 5000];
        let n = p.node_read(f.ino, 100, &mut buf).unwrap();
        assert_eq!(&buf[..n], &files()[5 + 7].1[100..100 + n]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_reads_across_packages_under_a_tiny_budget() {
        let _budget = crate::membudget::tests::budget_lock();
        crate::membudget::set_cache_budget(64 << 10);
        let pkgs: Vec<(Package, PathBuf)> = (0..6).map(|i| package(&format!("tiny{i}"))).collect();
        let all = files();
        let stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            // closes every package now and then, as reclaiming does with
            // idle ones, while the readers go on
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    for (p, _) in &pkgs {
                        crate::membudget::Reclaim::close_if_idle(&*p.live, u64::MAX);
                    }
                    std::thread::sleep(Duration::from_millis(3));
                }
            });
            let readers: Vec<_> = (0..8u64)
                .map(|t| {
                    let (pkgs, all) = (&pkgs, &all);
                    s.spawn(move || {
                        let mut x = 0x9e37_79b9_7f4a_7c15u64 ^ t;
                        let mut buf = vec![0u8; 40_000];
                        for _ in 0..400 {
                            x ^= x << 13;
                            x ^= x >> 7;
                            x ^= x << 17;
                            let p = &pkgs[(x % pkgs.len() as u64) as usize].0;
                            let (path, c) = &all[((x >> 4) % all.len() as u64) as usize];
                            let off = (x >> 8) as usize % c.len().max(1);
                            let len = ((x >> 40) as usize % buf.len()) + 1;
                            let n = p.read_at(path, off as u64, &mut buf[..len]).unwrap();
                            assert_eq!(&buf[..n], &c[off..(off + len).min(c.len())], "{path}");
                        }
                    })
                })
                .collect();
            for r in readers {
                r.join().unwrap();
            }
            stop.store(true, Ordering::Relaxed);
        });
        for (p, _) in &pkgs {
            if let Some(o) = p.live.try_opened() {
                o.files.read_or_recover().check();
                o.meta.check();
            }
        }
        for (_, dir) in pkgs {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn dir_index_finds_names_in_any_order() {
        let e = |n: &str, ino| DirEntry {
            name: n.into(),
            ino,
            kind: FileKind::File,
        };
        let sorted = Dir::new(vec![e("a", 2), e("b", 3), e("c", 4)]);
        assert!(sorted.order.is_none());
        let mixed = Dir::new(vec![e("zz", 2), e("a", 3), e("m", 4), e("b", 5)]);
        assert!(mixed.order.is_some());
        for d in [&sorted, &mixed] {
            for x in d.list.iter() {
                assert_eq!(d.find(&x.name).unwrap().ino, x.ino);
            }
            assert!(d.find("nope").is_none());
            assert!(d.find("").is_none());
        }
    }
}
