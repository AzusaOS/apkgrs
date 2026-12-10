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

#[derive(Default)]
struct Nodes {
    paths: HashMap<u32, String>,
    attrs: HashMap<u32, Attr>,
    dirs: HashMap<u32, Arc<Vec<DirEntry>>>,
}

/// An opened (downloaded header + hash table, mounted squashfs) package.
struct Opened {
    image: Image,
    sq: Mutex<Squashfs>,
    /// squashfs inode number of the root directory
    root_n: u32,
    nodes: Mutex<Nodes>,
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
        // a read in progress keeps its own reference until it is done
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
        let opened = Opened {
            image,
            sq: Mutex::new(sq),
            root_n: root.inode_number,
            nodes: Mutex::new(Nodes::default()),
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

    fn norm(path: &str) -> String {
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        format!("/{}", parts.join("/"))
    }

    /// Attributes of the node at `path`.
    pub fn stat(&self, path: &str) -> Result<Attr> {
        let o = self.opened()?;
        let p = Self::norm(path);
        o.attr_of_path(&p)
    }

    /// List the directory at `path` (without `.`/`..`).
    pub fn read_dir(&self, path: &str) -> Result<Vec<DirEntry>> {
        let o = self.opened()?;
        let a = o.attr_of_path(&Self::norm(path))?;
        o.node_readdir(a.ino).map(|v| v.as_ref().clone())
    }

    /// Target of the symlink at `path`.
    pub fn read_link(&self, path: &str) -> Result<String> {
        let o = self.opened()?;
        let mut dev = o.dev();
        o.sq.lock_or_recover()
            .read_symlink(&mut dev, &Self::norm(path))
            .map_err(not_found_or)
    }

    /// Read from the regular file at `path`.
    pub fn read_at(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let o = self.opened()?;
        o.read_path(&Self::norm(path), offset, buf)
    }

    /// Read a whole regular file.
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>> {
        let a = self.stat(path)?;
        if a.kind != FileKind::File {
            return Err(Error::Invalid(format!("{path} is not a regular file")));
        }
        let mut buf = vec![0u8; a.size as usize];
        let n = self.read_at(path, 0, &mut buf)?;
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
        let o = self.opened()?;
        let p = o.path_of(ino)?;
        let mut dev = o.dev();
        o.sq.lock_or_recover()
            .read_symlink(&mut dev, &p)
            .map_err(not_found_or)
    }

    /// Read file node `ino`.
    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    pub(crate) fn node_read(&self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let o = self.opened()?;
        let p = o.path_of(ino)?;
        o.read_path(&p, offset, buf)
    }
}

impl Opened {
    fn dev(&self) -> PkgDevice {
        PkgDevice {
            image: self.image.clone(),
            pos: 0,
        }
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

    fn attr_of_path(&self, path: &str) -> Result<Attr> {
        let mut dev = self.dev();
        let m = self
            .sq
            .lock_or_recover()
            .inode_meta(&mut dev, path)
            .map_err(not_found_or)?;
        let ino = self.to_local(m.inode_number);
        let a = Attr {
            ino,
            kind: FileKind::from_entry(m.kind),
            perm: m.mode,
            uid: m.uid,
            gid: m.gid,
            mtime: m.mtime,
            size: m.file_size,
        };
        let mut nodes = self.nodes.lock_or_recover();
        nodes.paths.entry(ino).or_insert_with(|| path.to_string());
        nodes.attrs.insert(ino, a.clone());
        Ok(a)
    }

    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    fn node_attr(&self, ino: u32) -> Result<Attr> {
        if let Some(a) = self.nodes.lock_or_recover().attrs.get(&ino) {
            return Ok(a.clone());
        }
        let p = self.path_of(ino)?;
        self.attr_of_path(&p)
    }

    fn node_readdir(&self, ino: u32) -> Result<Arc<Vec<DirEntry>>> {
        if let Some(d) = self.nodes.lock_or_recover().dirs.get(&ino) {
            return Ok(d.clone());
        }
        let p = self.path_of(ino)?;
        let mut dev = self.dev();
        let raw = self
            .sq
            .lock_or_recover()
            .list_path(&mut dev, &p)
            .map_err(not_found_or)?;
        let list: Vec<DirEntry> = raw
            .into_iter()
            .map(|e| DirEntry {
                ino: self.to_local(e.inode),
                kind: FileKind::from_entry(e.kind),
                name: e.name,
            })
            .collect();
        let list = Arc::new(list);
        let mut nodes = self.nodes.lock_or_recover();
        for e in list.iter() {
            nodes.paths.entry(e.ino).or_insert_with(|| {
                if p == "/" {
                    format!("/{}", e.name)
                } else {
                    format!("{p}/{}", e.name)
                }
            });
        }
        nodes.dirs.insert(ino, list.clone());
        Ok(list)
    }

    #[cfg_attr(not(feature = "fuse"), allow(dead_code))]
    fn node_lookup(&self, parent: u32, name: &str) -> Result<Attr> {
        let list = self.node_readdir(parent)?;
        let e = list
            .iter()
            .find(|e| e.name == name)
            .ok_or(Error::NotFound)?;
        self.node_attr(e.ino)
    }

    fn read_path(&self, path: &str, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut dev = self.dev();
        let sq = self.sq.lock_or_recover();
        let mut h = sq
            .open_file_read_handle(&mut dev, path)
            .map_err(not_found_or)?;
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
