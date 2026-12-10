//! A single package: lazily downloaded, verified, and browsable through its
//! squashfs image (read with `fstool`).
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fstool::block::BlockDevice;
use fstool::fs::EntryKind;
use fstool::fs::squashfs::Squashfs;

use crate::error::{Error, Result};
use crate::http::Net;
use crate::json::Value;
use crate::remote::RemoteFile;
use crate::sync::LockExt as _;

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
    paths: HashMap<u32, String>,
    attrs: HashMap<u32, Attr>,
    dirs: HashMap<u32, Arc<Dir>>,
}

/// Most idle `Squashfs` instances kept per package. One is needed per
/// concurrent metadata operation (`Squashfs` is not `Sync`); opening one
/// only reads the 96-byte superblock, but each lazily loads its own id
/// table, so idle ones are kept for reuse.
const SQ_POOL: usize = 8;

/// Memory budget for the cached decompressed blocks of the open file
/// handles of one package (each holds about one block); the number of
/// handles is this divided by the image's block size, within
/// `HANDLES_MIN..=HANDLES_MAX`.
const HANDLES_BUDGET: usize = 8 << 20;
const HANDLES_MIN: usize = 4;
const HANDLES_MAX: usize = 128;

/// `Read + Seek + Send`, to type-erase fstool's file read handle (its type
/// lives in a private module and cannot be named).
trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

/// A file read handle together with the device it borrows.
///
/// fstool's read handle borrows `&'a mut dyn BlockDevice` for its whole
/// life, and keeps the last decompressed block and the fragment tail of
/// its file: keeping it between reads is what saves decompressing the same
/// data again. To keep it, it is stored with the device it borrows: the
/// device lives in its own heap allocation, owned through a raw pointer
/// (so no `Box` asserting uniqueness is moved while the borrow exists),
/// is never accessed by this struct while the handle lives, and is freed
/// in `drop` only after the handle is.
struct OwnedHandle {
    /// Borrows `*dev`; dropped first (see `Drop`).
    handle: std::mem::ManuallyDrop<Box<dyn ReadSeek>>,
    /// From `Box::into_raw`; freed in `Drop`.
    dev: *mut PkgDevice,
}

// SAFETY: the handle is `Send`, and `dev` is a uniquely owned `PkgDevice`
// (which is `Send`) only ever reached through the handle.
unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    /// Open the regular file at `path` on its own device.
    fn open(sq: &Squashfs, dev: PkgDevice, path: &str) -> fstool::Result<OwnedHandle> {
        let dev = Box::into_raw(Box::new(dev));
        // SAFETY: `dev` is a fresh, valid allocation; the only reference
        // made to it is this one, which the handle keeps, and the
        // allocation outlives the handle (freed in `drop`, after it).
        let devref: &'static mut PkgDevice = unsafe { &mut *dev };
        match sq.open_file_read_handle(devref, path) {
            Ok(h) => Ok(OwnedHandle {
                handle: std::mem::ManuallyDrop::new(Box::new(h)),
                dev,
            }),
            Err(e) => {
                // SAFETY: the error borrows nothing; the reference above is
                // dead, so the allocation can be freed.
                drop(unsafe { Box::from_raw(dev) });
                Err(e)
            }
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let h = &mut **self.handle;
        h.seek(SeekFrom::Start(offset))?;
        let mut done = 0;
        while done < buf.len() {
            match h.read(&mut buf[done..])? {
                0 => break,
                n => done += n,
            }
        }
        Ok(done)
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the handle is dropped exactly once, here, before the
        // device it borrows; then the device allocation from
        // `Box::into_raw` is freed, with no reference to it left.
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.handle);
            drop(Box::from_raw(self.dev));
        }
    }
}

/// Bounded LRU of open file read handles, by local inode number. Each
/// handle has its own lock: reads of different files run in parallel,
/// reads of one file take turns on its cached block.
struct Handles {
    map: HashMap<u32, (u64, Arc<Mutex<OwnedHandle>>)>,
    tick: u64,
    cap: usize,
}

impl Handles {
    fn new(cap: usize) -> Handles {
        Handles {
            map: HashMap::new(),
            tick: 0,
            cap,
        }
    }

    fn get(&mut self, ino: u32) -> Option<Arc<Mutex<OwnedHandle>>> {
        self.tick += 1;
        let tick = self.tick;
        self.map.get_mut(&ino).map(|e| {
            e.0 = tick;
            e.1.clone()
        })
    }

    /// Cache `h` for `ino` (or return the one another thread cached
    /// meanwhile), evicting the least recently used beyond the bound.
    fn insert(&mut self, ino: u32, h: OwnedHandle) -> Arc<Mutex<OwnedHandle>> {
        if let Some(h) = self.get(ino) {
            return h;
        }
        while self.map.len() >= self.cap {
            let Some(old) = self.map.iter().min_by_key(|e| e.1.0).map(|e| *e.0) else {
                break;
            };
            // a read in progress keeps its own reference until it is done
            self.map.remove(&old);
        }
        let h = Arc::new(Mutex::new(h));
        self.map.insert(ino, (self.tick, h.clone()));
        h
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}

/// An opened (downloaded header + hash table, mounted squashfs) package.
struct Opened {
    image: Image,
    /// Idle `Squashfs` instances (see [`SQ_POOL`]).
    sq_pool: Mutex<Vec<Squashfs>>,
    /// squashfs inode number of the root directory
    root_n: u32,
    nodes: Mutex<Nodes>,
    handles: Mutex<Handles>,
}

/// A `Squashfs` taken from [`Opened::sq_pool`], given back on drop.
struct SqGuard<'a> {
    o: &'a Opened,
    sq: Option<Squashfs>,
}

impl std::ops::Deref for SqGuard<'_> {
    type Target = Squashfs;
    fn deref(&self) -> &Squashfs {
        self.sq.as_ref().expect("taken until drop")
    }
}

impl Drop for SqGuard<'_> {
    fn drop(&mut self) {
        if let Some(sq) = self.sq.take() {
            let mut pool = self.o.sq_pool.lock_or_recover();
            if pool.len() < SQ_POOL {
                pool.push(sq);
            }
        }
    }
}

enum State {
    Closed,
    Open(Arc<Opened>),
    Failed(Instant, String),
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
    /// Last access, seconds since the Unix epoch (0: never).
    last_used: AtomicU64,
    /// Every block of the local file was verified present (background
    /// filling is done); survives unloading, reset when the file is evicted.
    complete: AtomicBool,
    /// Background filling after a failure: not before `.0`; `.1` is the
    /// next delay (doubling up to an hour, reset on success).
    fill_backoff: Mutex<(Option<Instant>, Duration)>,
    /// A local unsigned squashfs image at `local` (see `Config::unsigned`).
    unsigned: bool,
    state: Mutex<State>,
}

impl std::fmt::Debug for Package {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Package")
            .field("name", &self.name)
            .field("path", &self.rel_path)
            .finish()
    }
}

fn not_found_or(e: fstool::Error) -> Error {
    match &e {
        fstool::Error::InvalidArgument(m) if m.contains("no such entry") => Error::NotFound,
        _ => Error::fs(e),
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
            last_used: AtomicU64::new(0),
            complete: AtomicBool::new(false),
            fill_backoff: Mutex::new((None, FILL_RETRY_MIN)),
            unsigned: false,
            state: Mutex::new(State::Closed),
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
        match self.last_used.load(Ordering::Relaxed) {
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
        matches!(*self.state.lock_or_recover(), State::Open(_))
    }

    /// Unload the package from memory if it was not used since `cutoff`:
    /// its squashfs index, hash table and node caches are dropped, the
    /// cache file stays, and the next access reopens it from disk (inode
    /// numbers are unchanged). Returns whether it was unloaded.
    pub(crate) fn unload_if_idle(&self, cutoff: SystemTime) -> bool {
        let mut st = self.state.lock_or_recover();
        if !matches!(*st, State::Open(_)) || self.last_used().is_some_and(|t| t >= cutoff) {
            return false;
        }
        // a read in progress keeps its own reference until it is done;
        // the cached file handles (decompressed blocks) go now regardless
        if let State::Open(o) = &*st {
            o.handles.lock_or_recover().clear();
        }
        *st = State::Closed;
        true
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
        let o = match &*self.state.lock_or_recover() {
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
        let mut st = self.state.lock_or_recover();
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
        if let State::Open(o) = &*st {
            o.handles.lock_or_recover().clear();
        }
        *st = State::Closed;
        Ok(res)
    }

    fn opened(&self) -> Result<Arc<Opened>> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| d.as_secs().max(1));
        self.last_used.store(now, Ordering::Relaxed);
        let mut st = self.state.lock_or_recover();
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
                Ok(o)
            }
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
        let root = sq.inode_meta(&mut dev, "/").map_err(Error::fs)?;
        let cap =
            (HANDLES_BUDGET / sq.block_size().max(1) as usize).clamp(HANDLES_MIN, HANDLES_MAX);
        let opened = Opened {
            image,
            sq_pool: Mutex::new(vec![sq]),
            root_n: root.inode_number,
            nodes: Mutex::new(Nodes::default()),
            handles: Mutex::new(Handles::new(cap)),
        };
        opened
            .nodes
            .lock_or_recover()
            .paths
            .insert(1, "/".to_string());
        Ok(opened)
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
    fn dev(&self) -> PkgDevice {
        PkgDevice {
            image: self.image.clone(),
            pos: 0,
        }
    }

    /// A `Squashfs` for this image, for the duration of one operation.
    fn sq(&self) -> Result<SqGuard<'_>> {
        let sq = self.sq_pool.lock_or_recover().pop();
        let sq = match sq {
            Some(sq) => sq,
            None => Squashfs::open(&mut self.dev()).map_err(Error::fs)?,
        };
        Ok(SqGuard {
            o: self,
            sq: Some(sq),
        })
    }

    fn to_local(&self, n: u32) -> u32 {
        if n == self.root_n {
            1
        } else if n == 1 {
            self.root_n
        } else {
            n
        }
    }

    fn path_of(&self, ino: u32) -> Result<String> {
        if let Some(p) = self.nodes.lock_or_recover().paths.get(&ino) {
            return Ok(p.clone());
        }
        self.discover(ino)
    }

    /// Find the path of a node never seen through lookup/readdir (e.g. one
    /// the kernel learned from a previous process) by walking the tree.
    /// Every directory listed on the way is cached.
    fn discover(&self, ino: u32) -> Result<String> {
        let mut queue = std::collections::VecDeque::from([1u32]);
        while let Some(dir) = queue.pop_front() {
            for e in self.node_readdir(dir)?.iter() {
                if e.ino == ino {
                    return self.path_of_known(ino);
                }
                if e.kind == FileKind::Dir {
                    queue.push_back(e.ino);
                }
            }
        }
        Err(Error::NotFound)
    }

    fn path_of_known(&self, ino: u32) -> Result<String> {
        self.nodes
            .lock_or_recover()
            .paths
            .get(&ino)
            .cloned()
            .ok_or(Error::NotFound)
    }

    /// Local inode of the node at `path`, walking the cached (indexed)
    /// directory listings. `.` and empty components are skipped; like the
    /// squashfs path walk, `..` and symlinks are not interpreted.
    fn ino_of_path(&self, path: &str) -> Result<u32> {
        let mut ino = 1;
        for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
            ino = self.dir(ino)?.find(part).ok_or(Error::NotFound)?.ino;
        }
        Ok(ino)
    }

    fn node_attr(&self, ino: u32) -> Result<Attr> {
        if let Some(a) = self.nodes.lock_or_recover().attrs.get(&ino) {
            return Ok(a.clone());
        }
        let path = self.path_of(ino)?;
        let m = self
            .sq()?
            .inode_meta(&mut self.dev(), &path)
            .map_err(not_found_or)?;
        let a = Attr {
            ino: self.to_local(m.inode_number),
            kind: FileKind::from_entry(m.kind),
            perm: m.mode,
            uid: m.uid,
            gid: m.gid,
            mtime: m.mtime,
            size: m.file_size,
        };
        self.nodes.lock_or_recover().attrs.insert(ino, a.clone());
        Ok(a)
    }

    fn node_readdir(&self, ino: u32) -> Result<Arc<Vec<DirEntry>>> {
        Ok(self.dir(ino)?.list.clone())
    }

    /// Listing of directory node `ino`, cached with its name index.
    fn dir(&self, ino: u32) -> Result<Arc<Dir>> {
        if let Some(d) = self.nodes.lock_or_recover().dirs.get(&ino) {
            return Ok(d.clone());
        }
        let p = self.path_of(ino)?;
        let raw = self
            .sq()?
            .list_path(&mut self.dev(), &p)
            .map_err(not_found_or)?;
        let list: Vec<DirEntry> = raw
            .into_iter()
            .map(|e| DirEntry {
                ino: self.to_local(e.inode),
                kind: FileKind::from_entry(e.kind),
                name: e.name,
            })
            .collect();
        let dir = Arc::new(Dir::new(list));
        let mut nodes = self.nodes.lock_or_recover();
        for e in dir.list.iter() {
            nodes.paths.entry(e.ino).or_insert_with(|| {
                if p == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{p}/{}", e.name)
                }
            });
        }
        // another thread may have listed it meanwhile: keep the first
        Ok(nodes.dirs.entry(ino).or_insert(dir).clone())
    }

    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    fn node_lookup(&self, parent: u32, name: &str) -> Result<Attr> {
        let ino = self.dir(parent)?.find(name).ok_or(Error::NotFound)?.ino;
        self.node_attr(ino)
    }

    fn readlink(&self, ino: u32) -> Result<String> {
        let p = self.path_of(ino)?;
        self.sq()?
            .read_symlink(&mut self.dev(), &p)
            .map_err(not_found_or)
    }

    /// Read from file node `ino` through its cached read handle (opened on
    /// first use, kept while recently used).
    fn read(&self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let cached = self.handles.lock_or_recover().get(ino);
        let h = match cached {
            Some(h) => h,
            None => {
                let p = self.path_of(ino)?;
                let h = OwnedHandle::open(&*self.sq()?, self.dev(), &p).map_err(not_found_or)?;
                self.handles.lock_or_recover().insert(ino, h)
            }
        };
        let n = h.lock_or_recover().read_at(offset, buf)?;
        Ok(n)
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
            let a = p.stat(&path).unwrap();
            let m = sq.inode_meta(&mut dev, &path).unwrap();
            assert_eq!(
                (a.perm, a.uid, a.gid, a.mtime, a.size, a.kind),
                (m.mode, m.uid, m.gid, m.mtime, m.file_size, FileKind::File)
            );
        }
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
    fn handle_cache_is_bounded_and_dropped_on_unload() {
        let (p, dir) = package("bounded");
        let o = p.opened().unwrap();
        o.handles.lock_or_recover().cap = 3;
        let all = files();
        for (path, c) in &all {
            assert_eq!(&p.read_file(path).unwrap(), c);
            assert!(o.handles.lock_or_recover().map.len() <= 3);
        }
        // the most recently used are kept
        let last = o.ino_of_path(&all[all.len() - 1].0).unwrap();
        assert!(o.handles.lock_or_recover().map.contains_key(&last));
        // touching one makes it survive the next insertions
        let keep = o.ino_of_path(&all[all.len() - 3].0).unwrap();
        p.read_file(&all[all.len() - 3].0).unwrap();
        p.read_file(&all[0].0).unwrap();
        p.read_file(&all[1].0).unwrap();
        assert!(o.handles.lock_or_recover().map.contains_key(&keep));
        assert!(!o.handles.lock_or_recover().map.contains_key(&last));
        // unloading drops them even while someone holds the package open
        let future = SystemTime::now() + Duration::from_secs(60);
        assert!(p.unload_if_idle(future));
        assert!(o.handles.lock_or_recover().map.is_empty());
        assert!(!p.is_open());
        // and reading again reopens
        assert_eq!(p.read_file(&all[0].0).unwrap(), all[0].1);
        drop(o);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_reads_return_the_right_bytes() {
        let (p, dir) = package("concurrent");
        p.opened().unwrap().handles.lock_or_recover().cap = 5;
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
                        let off = (x >> 8) as usize % c.len();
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
