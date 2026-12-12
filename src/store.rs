//! Local persistent index of a package database (replaces the Go
//! implementation's bolt database).
//!
//! File layout (format 4):
//!
//! ```text
//! head:
//!   "APKGRSDB" | u32 format (4) | u64 head length | varblob version
//!   u32 record count | records: u8 0, hash, u64 size, u32 inodes,
//!       varblob name, path, header, signature,
//!       u64 metadata offset (from the end of the head's checksum),
//!       u32 metadata length, metadata sha256
//!   u32 ldso count, u64 ldso offset (as metadata offsets), u64 ldso
//!       length, ldso sha256
//!   u32 provides count, u64 offset, u64 length, sha256 (format 4)
//!   u32 pin count    | pins (APDB pin encoding)
//! sha256 of the head
//! ldso entries (i32 flags, u32 os_version, u64 hwcap, varblob key, varblob value)
//! provided paths (see `provides::encode`)
//! metadata of every package
//! ```
//!
//! Opening reads and checks the head only: the ld.so.cache entries, the
//! provided paths and the metadata, most of the file, are read on demand
//! and checked against their own sha256.
//!
//! Formats 1 and 2 (still read, never written) have the records in APDB
//! record encoding (metadata inline), the pins only from format 2, and one
//! sha256 of the whole file at its end. Format 3 has no provided paths.
//! Older formats are converted once when the cache is writable.
//!
//! The file is rewritten atomically (temp file + rename) on every update.
//! Metadata JSON is not kept in memory: records remember where it lives in
//! the file and [`Store::read_meta`] fetches it on demand.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::apdb::{PackageRecord, Pin};
use crate::collate::{Key, collated_version};
use crate::error::{Error, Result};
use crate::json::Value;
use crate::ldcache;
use crate::provides;
use crate::remote::pio::PFile;
use crate::sig::{self, Cursor, SIGNATURE_SIZE};

const MAGIC: &[u8; 8] = b"APKGRSDB";
const FORMAT: u32 = 4;
/// Magic, format and head length of a format 3+ index (read the same way).
const PREAMBLE: usize = 8 + 4 + 8;

/// In-memory view of a stored package (metadata stays on disk).
#[derive(Debug, Clone)]
pub struct StoredPackage {
    pub hash: [u8; 32],
    pub size: u64,
    pub inodes: u32,
    pub name: String,
    pub path: String,
    pub header: Vec<u8>,
    pub sig: Vec<u8>,
    meta_off: u64,
    meta_len: u32,
    /// sha256 of the metadata (format 3+; older indexes had one checksum
    /// over everything, metadata included).
    meta_sum: Option<[u8; 32]>,
    /// Index in the store's `packages`.
    pos: u32,
}

/// An open index file, read by offset.
struct Handle(PFile, u64);

impl Handle {
    /// The open file and its length when opened (the file is never
    /// modified in place: a new index is renamed over it).
    fn new(f: File) -> std::io::Result<Handle> {
        let len = f.metadata()?.len();
        Ok(Handle(PFile::new(f), len))
    }

    /// Read `len` bytes at `off`. Offsets and lengths come from the head,
    /// which whoever owns the data directory can rewrite along with its
    /// (unkeyed) checksum: a range past the end of the file is refused
    /// before anything is allocated for it.
    fn read_vec(&self, off: u64, len: u64) -> std::io::Result<Vec<u8>> {
        if off.checked_add(len).is_none_or(|end| end > self.1) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "section out of the index file",
            ));
        }
        let mut buf = vec![0u8; len as usize];
        if self.0.read_at(&mut buf, off)? != buf.len() {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(buf)
    }
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Handle")
    }
}

/// Loaded index of one database (one name/os/arch).
#[derive(Debug, Default)]
pub struct Store {
    file: PathBuf,
    /// The index file this store was loaded from, kept open: metadata is
    /// read from it by offset, and another process may rename a new index
    /// over `file` at any time. The handle keeps reading the loaded one.
    handle: Option<Handle>,
    /// Format of the loaded file.
    format: u32,
    /// Version stamp (`YYYYMMDDhhmmss`) of the last applied database; empty
    /// when nothing was ever downloaded.
    pub version: String,
    packages: Vec<StoredPackage>,
    /// collated name → index in `packages`
    by_name: BTreeMap<Vec<u8>, usize>,
    /// full name → index in `packages`, for exact lookups (the most
    /// frequent ones: every path under a package root starts with one)
    exact: HashMap<Box<str>, usize>,
    by_hash: HashMap<[u8; 32], usize>,
    /// Where the ld.so.cache entries are: they are decoded on first use,
    /// most users of the library never need them.
    ldso_src: LdsoSrc,
    /// target path → ld.so.cache entry (or why they could not be read)
    ldso: OnceLock<std::result::Result<BTreeMap<String, ldcache::Entry>, String>>,
    /// channel → prefix → version (nested, so a lookup borrows its keys)
    pins: BTreeMap<String, BTreeMap<String, String>>,
    /// Where the provided paths are (format 4+), decoded on first use.
    prov_src: Option<Section>,
    prov: OnceLock<std::result::Result<provides::Table, String>>,
    /// Per package (by index in `packages`), a number the database keeps
    /// for it (its inode slot), or `NO_HINT`: made on first use.
    hints: OnceLock<Box<[AtomicU32]>>,
}

/// No hint recorded (see [`Store::hint`]).
const NO_HINT: u32 = u32::MAX;

/// A checksummed section after the head: `count` items, `len` bytes at
/// `off`.
#[derive(Debug, Clone, Copy)]
struct Section {
    count: u32,
    off: u64,
    len: u64,
    sum: [u8; 32],
}

/// The encoded ld.so.cache entries of an index.
#[derive(Debug, Default)]
enum LdsoSrc {
    /// None (a new index).
    #[default]
    Empty,
    /// `count` entries in these bytes (format 1 and 2: inside the
    /// checksummed body).
    Inline(u32, Vec<u8>),
    /// `count` entries at `off`, `len` bytes, with their sha256.
    File {
        count: u32,
        off: u64,
        len: u64,
        sum: [u8; 32],
    },
}

/// How a database update affects the stored pins.
#[derive(Debug, Clone)]
pub enum PinUpdate {
    /// Add or overwrite these pins (delta updates).
    Merge(Vec<Pin>),
    /// The given set becomes the complete pin list (full database).
    Replace(Vec<Pin>),
}

/// Decode one ld.so.cache entry; `decode`: false only skips it.
fn rd_ldso(c: &mut Cursor<'_>, decode: bool) -> Result<Option<ldcache::Entry>> {
    let flags = c.u32_be()? as i32;
    let os_version = c.u32_be()?;
    let hwcap = c.u64_be()?;
    let key = c.varblob(4096)?;
    let value = c.varblob(4096)?;
    Ok(decode.then(|| ldcache::Entry {
        flags,
        key: String::from_utf8_lossy(key).into_owned(),
        value: String::from_utf8_lossy(value).into_owned(),
        os_version,
        hwcap,
    }))
}

/// Whether a new index could be written next to `file` (probed with a
/// temporary file): an index in a read-only cache is used as it is.
fn writable(file: &Path) -> bool {
    let mut probe = file.as_os_str().to_owned();
    probe.push(format!(".{}.probe", std::process::id()));
    let ok = File::create(&probe).is_ok();
    let _ = fs::remove_file(&probe);
    ok
}

fn utf8(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|_| Error::Format("non utf-8 package name".into()))
}

impl Store {
    /// Empty store that will be saved to `file`.
    pub fn empty(file: PathBuf) -> Store {
        Store {
            file,
            ..Default::default()
        }
    }

    /// Load `file`, or return an empty store if it does not exist or is
    /// damaged (it will simply be downloaded again).
    pub fn load(file: PathBuf) -> Store {
        match Self::try_load(&file) {
            Ok(mut s) if s.format < FORMAT && !s.version.is_empty() && writable(&file) => {
                // written by an older version: convert it once, so that
                // later opens only read the head
                let version = s.version.clone();
                if let Err(e) = s.merge_and_save(&version, Vec::new(), PinUpdate::Merge(Vec::new()))
                {
                    crate::log!("apkgdb: could not convert index {}: {e}", file.display());
                }
                s
            }
            Ok(s) => s,
            Err(e) => {
                if !e.is_not_found() {
                    crate::log!("apkgdb: ignoring damaged index {}: {e}", file.display());
                }
                Store::empty(file)
            }
        }
    }

    fn try_load(file: &Path) -> Result<Store> {
        let mut handle = File::open(file)?;
        let mut pre = [0u8; PREAMBLE];
        let n = PFile::new(handle.try_clone()?).read_at(&mut pre, 0)?;
        if n < 12 || &pre[..8] != MAGIC {
            return Err(Error::Format("bad index magic".into()));
        }
        let format = u32::from_be_bytes(pre[8..12].try_into().unwrap());
        let (data, meta_base) = match format {
            1 | 2 => {
                // one checksum over everything
                let mut data = Vec::new();
                handle.seek(std::io::SeekFrom::Start(0))?;
                handle.read_to_end(&mut data)?;
                (data, None)
            }
            3 | FORMAT if n == PREAMBLE => {
                // the head only: the metadata after it is read on demand
                let head = u64::from_be_bytes(pre[12..].try_into().unwrap());
                let len = handle.metadata()?.len();
                if head < PREAMBLE as u64 || head.saturating_add(32) > len {
                    return Err(Error::Format("bad index head length".into()));
                }
                let mut data = vec![0u8; head as usize + 32];
                if PFile::new(handle.try_clone()?).read_at(&mut data, 0)? != data.len() {
                    return Err(Error::Format("index truncated".into()));
                }
                (data, Some(head + 32))
            }
            _ => return Err(Error::Format("unsupported index format".into())),
        };
        if data.len() < 12 + 32 {
            return Err(Error::Format("index truncated".into()));
        }
        let (body, sum) = data.split_at(data.len() - 32);
        // The checksum is computed on another core while this one decodes:
        // nothing decoded is used unless it matches.
        let (parsed, hash) = std::thread::scope(|s| {
            let hasher = (body.len() > 1 << 20)
                .then(|| {
                    std::thread::Builder::new()
                        .spawn_scoped(s, || sig::sha256(body))
                        .ok()
                })
                .flatten();
            let parsed = Self::parse(file, handle, format, body, meta_base);
            let hash = match hasher.map(|h| h.join()) {
                Some(Ok(h)) => h,
                _ => sig::sha256(body),
            };
            (parsed, hash)
        });
        if hash != sum {
            return Err(Error::Integrity("index checksum mismatch".into()));
        }
        parsed
    }

    /// Decode the checksummed `body` of an index of `format`, whose
    /// ld.so.cache entries and metadata (format 3+) start at `base`.
    fn parse(
        file: &Path,
        handle: File,
        format: u32,
        body: &[u8],
        meta_base: Option<u64>,
    ) -> Result<Store> {
        let mut c = Cursor::new(&body[12..]);
        if meta_base.is_some() {
            c.u64_be()?;
        }
        // offsets in the file of what the cursor reads
        let at = |c: &Cursor<'_>| 12 + c.position() as u64;
        let version = String::from_utf8_lossy(c.varblob(64)?).into_owned();
        let mut st = Store {
            file: file.to_path_buf(),
            handle: Some(Handle::new(handle)?),
            format,
            version,
            ..Default::default()
        };
        let count = c.u32_be()?;
        // (a damaged count fails at the end of the data, not here)
        let n = (count as usize).min(c.remaining() / 64);
        st.packages.reserve(n);
        st.by_hash.reserve(n);
        for _ in 0..count {
            let p = match meta_base {
                Some(base) => {
                    if c.u8()? != 0 {
                        return Err(Error::Format("bad index record".into()));
                    }
                    let hash = c.take(32)?.try_into().unwrap();
                    let size = c.u64_be()?;
                    let inodes = c.u32_be()?;
                    let name = utf8(c.varblob(256)?)?;
                    let path = utf8(c.varblob(256)?)?;
                    let header = c.varblob(256)?.to_vec();
                    let sig = c.varblob(SIGNATURE_SIZE as u64)?.to_vec();
                    let meta_off = base
                        .checked_add(c.u64_be()?)
                        .ok_or_else(|| Error::Format("bad metadata offset".into()))?;
                    StoredPackage {
                        hash,
                        size,
                        inodes,
                        name,
                        path,
                        header,
                        sig,
                        meta_off,
                        meta_len: c.u32_be()?,
                        meta_sum: Some(c.take(32)?.try_into().unwrap()),
                        pos: 0,
                    }
                }
                None => {
                    let r = PackageRecord::read(&mut c)?;
                    // meta is the last field of the record: it ends at the cursor
                    StoredPackage {
                        hash: r.hash,
                        size: r.size,
                        inodes: r.inodes,
                        name: r.name,
                        path: r.path,
                        header: r.header,
                        sig: r.sig,
                        meta_off: at(&c) - r.meta.len() as u64,
                        meta_len: r.meta.len() as u32,
                        meta_sum: None,
                        pos: 0,
                    }
                }
            };
            st.insert(p);
        }
        // the ld.so.cache entries are decoded on first use
        let count = c.u32_be()?;
        st.ldso_src = match meta_base {
            Some(base) => {
                let off = base
                    .checked_add(c.u64_be()?)
                    .ok_or_else(|| Error::Format("bad ld.so.cache offset".into()))?;
                LdsoSrc::File {
                    count,
                    off,
                    len: c.u64_be()?,
                    sum: c.take(32)?.try_into().unwrap(),
                }
            }
            None => {
                let from = c.position();
                for _ in 0..count {
                    rd_ldso(&mut c, false)?;
                }
                LdsoSrc::Inline(count, body[12 + from..12 + c.position()].to_vec())
            }
        };
        if format >= 4 {
            let count = c.u32_be()?;
            let off = meta_base
                .and_then(|b| b.checked_add(c.u64_be().ok()?))
                .ok_or_else(|| Error::Format("bad provides offset".into()))?;
            st.prov_src = Some(Section {
                count,
                off,
                len: c.u64_be()?,
                sum: c.take(32)?.try_into().unwrap(),
            });
        }
        st.exact = st
            .by_name
            .values()
            .map(|&i| (st.packages[i].name.as_str().into(), i))
            .collect();
        if format >= 2 {
            let n = c.u32_be()?;
            for _ in 0..n {
                if c.u8()? != 1 {
                    return Err(Error::Format("bad pin record".into()));
                }
                let p = Pin::read(&mut c)?;
                st.pins
                    .entry(p.channel)
                    .or_default()
                    .insert(p.prefix, p.version);
            }
        }
        Ok(st)
    }

    fn insert(&mut self, mut p: StoredPackage) {
        let key = collated_version(&p.name);
        let idx = self.packages.len();
        p.pos = u32::try_from(idx).expect("fewer than 2^32 packages");
        self.by_hash.insert(p.hash, idx);
        self.by_name.insert(key, idx);
        self.packages.push(p);
    }

    /// Number of packages reachable by name.
    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    /// Exact lookup by full name.
    pub fn get(&self, name: &str) -> Option<&StoredPackage> {
        self.exact.get(name).map(|&i| &self.packages[i])
    }

    /// The number recorded for `p` (a package of this store) by
    /// [`Store::set_hint`], if any. The database records there the inode
    /// slot of each package, so a lookup finds it without a shared lock.
    pub(crate) fn hint(&self, p: &StoredPackage) -> Option<u32> {
        let h = self.hints().get(p.pos as usize)?.load(Ordering::Acquire);
        (h != NO_HINT).then_some(h)
    }

    /// Record `value` (not `u32::MAX`) for `p`, a package of this store.
    pub(crate) fn set_hint(&self, p: &StoredPackage, value: u32) {
        debug_assert!(value != NO_HINT);
        if let Some(h) = self.hints().get(p.pos as usize) {
            h.store(value, Ordering::Release);
        }
    }

    fn hints(&self) -> &[AtomicU32] {
        self.hints.get_or_init(|| {
            (0..self.packages.len())
                .map(|_| AtomicU32::new(NO_HINT))
                .collect()
        })
    }

    /// Lookup by header hash.
    pub fn get_by_hash(&self, hash: &[u8; 32]) -> Option<&StoredPackage> {
        self.by_hash.get(hash).map(|&i| &self.packages[i])
    }

    /// Latest package whose name starts with `prefix + "."`, using version
    /// collation (so `foo.1.10` beats `foo.1.9`).
    pub fn latest_with_prefix(&self, prefix: &str) -> Option<&StoredPackage> {
        self.latest_with(prefix, None)
    }

    /// [`Store::latest_with_prefix`] of `name.version` (`version` given:
    /// a pinned version), without building that string.
    pub(crate) fn latest_with(&self, name: &str, version: Option<&str>) -> Option<&StoredPackage> {
        let mut bound = match version {
            Some(v) => Key::of(&[name, ".", v]),
            None => Key::of(&[name]),
        };
        bound.push(0xff);
        let (_, &i) = self
            .by_name
            .range::<[u8], _>((
                std::ops::Bound::Unbounded,
                std::ops::Bound::Excluded(bound.as_bytes()),
            ))
            .next_back()?;
        let p = &self.packages[i];
        let mut rest = p.name.strip_prefix(name)?;
        if let Some(v) = version {
            rest = rest.strip_prefix('.')?.strip_prefix(v)?;
        }
        rest.starts_with('.').then_some(p)
    }

    /// Packages from collation key `from` on, in collation order, with
    /// their keys.
    pub(crate) fn packages_from(
        &self,
        from: std::ops::Bound<&[u8]>,
    ) -> impl Iterator<Item = (&[u8], &StoredPackage)> {
        self.by_name
            .range::<[u8], _>((from, std::ops::Bound::Unbounded))
            .map(|(k, &i)| (k.as_slice(), &self.packages[i]))
    }

    /// All package names in collation order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.by_name
            .values()
            .map(|&i| self.packages[i].name.as_str())
    }

    /// Record a successful check against the repository: the index file's
    /// modification time is the last check, shared by every process.
    pub fn mark_checked(&self) {
        if let Ok(f) = File::options().write(true).open(&self.file) {
            let _ = f.set_modified(std::time::SystemTime::now());
        }
    }

    /// The last successful check (see [`Store::mark_checked`]).
    pub fn last_checked(&self) -> Option<std::time::SystemTime> {
        fs::metadata(&self.file).ok()?.modified().ok()
    }

    /// Read a package's raw JSON metadata from disk.
    pub fn read_meta(&self, p: &StoredPackage) -> Result<Vec<u8>> {
        let buf = if p.meta_len == 0 {
            Vec::new()
        } else {
            let f = self.handle.as_ref().ok_or(Error::NotFound)?;
            f.read_vec(p.meta_off, u64::from(p.meta_len))?
        };
        if p.meta_sum.is_some_and(|sum| sig::sha256(&buf) != sum) {
            return Err(Error::Integrity(format!(
                "{}: metadata checksum mismatch in {}",
                p.name,
                self.file.display()
            )));
        }
        Ok(buf)
    }

    /// target path → ld.so.cache entry, read and decoded on first use.
    fn ldso(&self) -> &std::result::Result<BTreeMap<String, ldcache::Entry>, String> {
        self.ldso.get_or_init(|| {
            let read;
            let (count, raw) = match &self.ldso_src {
                LdsoSrc::Empty => return Ok(BTreeMap::new()),
                LdsoSrc::Inline(count, raw) => (*count, &raw[..]),
                LdsoSrc::File {
                    count,
                    off,
                    len,
                    sum,
                } => {
                    let f = self.handle.as_ref().ok_or("index not open")?;
                    let buf = f.read_vec(*off, *len).map_err(|e| e.to_string())?;
                    if sig::sha256(&buf) != *sum {
                        return Err(format!(
                            "ld.so.cache entries checksum mismatch in {}",
                            self.file.display()
                        ));
                    }
                    read = buf;
                    (*count, &read[..])
                }
            };
            let mut c = Cursor::new(raw);
            let mut map = BTreeMap::new();
            for _ in 0..count {
                let e = rd_ldso(&mut c, true)
                    .map_err(|e| e.to_string())?
                    .expect("decoded");
                map.insert(e.value.clone(), e);
            }
            Ok(map)
        })
    }

    /// The provided paths, read and checked on first use; `None` when the
    /// index has none (or they are damaged, which is logged once).
    pub(crate) fn provides(&self) -> Option<&provides::Table> {
        let t = self.prov.get_or_init(|| {
            let Some(sec) = self.prov_src else {
                return Ok(provides::Table::default());
            };
            let f = self.handle.as_ref().ok_or("index not open")?;
            let buf = f.read_vec(sec.off, sec.len).map_err(|e| e.to_string())?;
            if sig::sha256(&buf) != sec.sum {
                return Err(format!(
                    "provides checksum mismatch in {}",
                    self.file.display()
                ));
            }
            provides::Table::decode(sec.count, buf, self.packages.len()).map_err(|e| e.to_string())
        });
        match t {
            Ok(t) => Some(t),
            Err(e) => {
                static LOGGED: std::sync::Once = std::sync::Once::new();
                LOGGED.call_once(|| crate::log!("apkgdb: {e}"));
                None
            }
        }
    }

    /// Package number `i`, as the provided paths refer to them.
    pub(crate) fn package_at(&self, i: u32) -> Option<&StoredPackage> {
        self.packages.get(i as usize)
    }

    /// ld.so.cache entries collected from every library package.
    pub fn ldso_entries(&self) -> impl Iterator<Item = &ldcache::Entry> {
        let map = match self.ldso() {
            Ok(m) => Some(m),
            Err(e) => {
                crate::log!("apkgdb: {e}");
                None
            }
        };
        map.into_iter().flat_map(|m| m.values())
    }

    /// Every package record (metadata included), in name collation order.
    pub fn records(&self) -> Result<Vec<PackageRecord>> {
        let mut out = Vec::with_capacity(self.by_name.len());
        for &i in self.by_name.values() {
            let p = &self.packages[i];
            let meta = self.read_meta(p)?;
            out.push(PackageRecord {
                hash: p.hash,
                size: p.size,
                inodes: p.inodes,
                name: p.name.clone(),
                path: p.path.clone(),
                header: p.header.clone(),
                sig: p.sig.clone(),
                meta,
            });
        }
        Ok(out)
    }

    /// Pinned version of `prefix` on `channel`, if any.
    pub fn pin(&self, channel: &str, prefix: &str) -> Option<&str> {
        self.pins.get(channel)?.get(prefix).map(String::as_str)
    }

    /// Whether there is any pin, of any channel.
    pub(crate) fn has_pins(&self) -> bool {
        !self.pins.is_empty()
    }

    /// All pins as (channel, prefix, version), ordered by channel then
    /// prefix.
    pub fn pins(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.pins.iter().flat_map(|(c, m)| {
            m.iter()
                .map(move |(p, v)| (c.as_str(), p.as_str(), v.as_str()))
        })
    }

    /// Merge `records` into this store under `version`, then rewrite the
    /// file. Packages already known (same header hash) are skipped; a new
    /// package with an existing name replaces the old name mapping.
    /// Returns the number of new packages.
    pub fn merge_and_save(
        &mut self,
        version: &str,
        records: Vec<PackageRecord>,
        pins: PinUpdate,
    ) -> Result<usize> {
        let (r, new) = self.merged(version, records, pins);
        if let Some(new) = new {
            *self = new;
        }
        r
    }

    /// [`Store::merge_and_save`] leaving this store as it is (readers may
    /// go on with it): returns the result, and the store to use from now
    /// on when there is one (the merged index, or an empty one when this
    /// index turned out damaged and was deleted).
    pub(crate) fn merged(
        &self,
        version: &str,
        records: Vec<PackageRecord>,
        pins: PinUpdate,
    ) -> (Result<usize>, Option<Store>) {
        match self.merge_to(version, records, pins) {
            Ok((added, new)) => (Ok(added), Some(new)),
            Err((e, damaged)) => {
                let empty = damaged.then(|| {
                    // a damaged index: start over, the next update
                    // downloads the whole database
                    crate::log!("apkgdb: dropping damaged index: {e}");
                    let _ = fs::remove_file(&self.file);
                    Store::empty(self.file.clone())
                });
                (Err(e), empty)
            }
        }
    }

    /// The work of [`Store::merged`]; an error tells whether this index is
    /// damaged.
    fn merge_to(
        &self,
        version: &str,
        records: Vec<PackageRecord>,
        pins: PinUpdate,
    ) -> std::result::Result<(usize, Store), (Error, bool)> {
        // Load every existing metadata blob before the file is replaced.
        let mut all = match self.records() {
            Ok(all) => all,
            Err(e @ Error::Integrity(_)) => return Err((e, true)),
            Err(e) => return Err((e, false)),
        };

        let mut name_pos: HashMap<Vec<u8>, usize> = all
            .iter()
            .enumerate()
            .map(|(i, r)| (collated_version(&r.name), i))
            .collect();
        let mut ldso = match self.ldso().clone() {
            Ok(m) => m,
            Err(e) => return Err((Error::Integrity(e), true)),
        };
        let mut known: std::collections::HashSet<[u8; 32]> = self.by_hash.keys().copied().collect();
        let mut added = 0;
        for r in records {
            if !known.insert(r.hash) {
                continue;
            }
            added += 1;
            if let Ok(meta) = Value::parse(&r.meta) {
                if let Some(raw) = meta.get("ld.so.cache").and_then(Value::as_str) {
                    match crate::base64::decode(raw.as_bytes())
                        .ok_or_else(|| Error::Format("bad base64".into()))
                        .and_then(|b| ldcache::parse(&b))
                    {
                        Ok(entries) => {
                            for e in entries {
                                ldso.insert(e.value.clone(), e);
                            }
                        }
                        Err(e) => {
                            crate::log!("apkgdb: {}: failed to parse ld.so.cache: {e}", r.name)
                        }
                    }
                }
            } else {
                crate::log!("apkgdb: {}: failed to parse metadata", r.name);
            }
            // a newer package of the same name replaces the old mapping
            let key = collated_version(&r.name);
            if let Some(&pos) = name_pos.get(&key) {
                all[pos] = r;
            } else {
                name_pos.insert(key, all.len());
                all.push(r);
            }
        }

        let mut pin_map: BTreeMap<(String, String), String> = self
            .pins()
            .map(|(c, p, v)| ((c.to_string(), p.to_string()), v.to_string()))
            .collect();
        match pins {
            PinUpdate::Merge(list) => {
                for p in list {
                    pin_map.insert((p.channel, p.prefix), p.version);
                }
            }
            PinUpdate::Replace(list) => {
                pin_map = list
                    .into_iter()
                    .map(|p| ((p.channel, p.prefix), p.version))
                    .collect();
            }
        }

        // Every provided path, rebuilt from all the metadata: records are
        // numbered in the order they are written.
        let mut prov_map = BTreeMap::new();
        for (i, r) in all.iter().enumerate() {
            if let Ok(meta) = Value::parse(&r.meta) {
                provides::collect(&meta, i as u32, &mut prov_map);
            }
        }
        let (prov_count, prov) = provides::encode(&prov_map);
        drop(prov_map);

        let mut ld = Vec::new();
        for e in ldso.values() {
            ld.extend_from_slice(&(e.flags as u32).to_be_bytes());
            ld.extend_from_slice(&e.os_version.to_be_bytes());
            ld.extend_from_slice(&e.hwcap.to_be_bytes());
            sig::put_varblob(&mut ld, e.key.as_bytes());
            sig::put_varblob(&mut ld, e.value.as_bytes());
        }
        // serialize: the head, its checksum, then the metadata
        let mut out = Vec::with_capacity(4 << 20);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT.to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes()); // head length, below
        sig::put_varblob(&mut out, version.as_bytes());
        out.extend_from_slice(&(all.len() as u32).to_be_bytes());
        let mut meta_off = (ld.len() + prov.len()) as u64;
        for r in &all {
            out.push(0);
            out.extend_from_slice(&r.hash);
            out.extend_from_slice(&r.size.to_be_bytes());
            out.extend_from_slice(&r.inodes.to_be_bytes());
            sig::put_varblob(&mut out, r.name.as_bytes());
            sig::put_varblob(&mut out, r.path.as_bytes());
            sig::put_varblob(&mut out, &r.header);
            sig::put_varblob(&mut out, &r.sig);
            out.extend_from_slice(&meta_off.to_be_bytes());
            out.extend_from_slice(&(r.meta.len() as u32).to_be_bytes());
            out.extend_from_slice(&sig::sha256(&r.meta));
            meta_off += r.meta.len() as u64;
        }
        // the ld.so.cache entries come first after the head, then the
        // metadata
        out.extend_from_slice(&(ldso.len() as u32).to_be_bytes());
        out.extend_from_slice(&0u64.to_be_bytes());
        out.extend_from_slice(&(ld.len() as u64).to_be_bytes());
        out.extend_from_slice(&sig::sha256(&ld));
        out.extend_from_slice(&prov_count.to_be_bytes());
        out.extend_from_slice(&(ld.len() as u64).to_be_bytes());
        out.extend_from_slice(&(prov.len() as u64).to_be_bytes());
        out.extend_from_slice(&sig::sha256(&prov));
        out.extend_from_slice(&(pin_map.len() as u32).to_be_bytes());
        for ((channel, prefix), version) in pin_map {
            Pin {
                channel,
                prefix,
                version,
            }
            .write(&mut out);
        }
        let head = out.len() as u64;
        out[12..PREAMBLE].copy_from_slice(&head.to_be_bytes());
        let sum = sig::sha256(&out);
        out.extend_from_slice(&sum);
        out.reserve(meta_off as usize);
        out.extend_from_slice(&ld);
        out.extend_from_slice(&prov);
        for r in &all {
            out.extend_from_slice(&r.meta);
        }

        if let Some(dir) = self.file.parent() {
            fs::create_dir_all(dir).map_err(|e| (e.into(), false))?;
        }
        // The cache directory may be shared by several processes (or several
        // `Db`s in one process) updating at once: each writes its own
        // temporary file, so the rename only ever installs a complete index.
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let mut tmp = self.file.clone().into_os_string();
        tmp.push(format!(
            ".{}.{}.tmp",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = PathBuf::from(tmp);
        let res = (|| {
            let mut t = File::create(&tmp)?;
            t.write_all(&out)?;
            t.sync_all()?;
            fs::rename(&tmp, &self.file)
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err((e.into(), false));
        }

        let new = Self::try_load(&self.file).map_err(|e| (e, false))?;
        Ok((added, new))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(name: &str, h: u8) -> PackageRecord {
        PackageRecord {
            hash: [h; 32],
            size: 100,
            inodes: 3,
            name: name.into(),
            path: format!("x/{name}.apkg"),
            header: vec![1, 2, 3],
            sig: vec![4, 5],
            meta: format!("{{\"full_name\":\"{name}\"}}").into_bytes(),
        }
    }

    fn pin(c: &str, p: &str, v: &str) -> Pin {
        Pin {
            channel: c.into(),
            prefix: p.into(),
            version: v.into(),
        }
    }

    #[test]
    fn merge_load_lookup() {
        let dir = std::env::temp_dir().join(format!("apkg-store-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("main.linux.amd64.apkgdb");
        let mut s = Store::load(file.clone());
        assert!(s.len() == 0);
        let n = s
            .merge_and_save(
                "20200101000000",
                vec![
                    rec("a.b.core.1.9.linux.amd64", 1),
                    rec("a.b.core.1.10.linux.amd64", 2),
                ],
                PinUpdate::Replace(vec![
                    pin("stable", "a.b.core", "1.9"),
                    pin("testing", "a.b.core", "2"),
                ]),
            )
            .unwrap();
        assert_eq!(n, 2);
        // duplicate hash skipped
        assert_eq!(
            s.merge_and_save(
                "20200102000000",
                vec![rec("a.b.core.1.9.linux.amd64", 1)],
                PinUpdate::Merge(vec![pin("testing", "a.b.core", "1.10")]),
            )
            .unwrap(),
            0
        );
        let s = Store::load(file);
        assert_eq!(s.version, "20200102000000");
        assert_eq!(s.len(), 2);
        let p = s.latest_with_prefix("a.b.core").unwrap();
        assert_eq!(p.name, "a.b.core.1.10.linux.amd64");
        assert_eq!(
            s.latest_with_prefix("a.b.core.1").unwrap().name,
            "a.b.core.1.10.linux.amd64"
        );
        assert!(s.latest_with_prefix("a.b.cor").is_none());
        assert_eq!(
            s.read_meta(p).unwrap(),
            b"{\"full_name\":\"a.b.core.1.10.linux.amd64\"}"
        );
        assert!(s.get("a.b.core.1.9.linux.amd64").is_some());
        assert_eq!(s.pin("stable", "a.b.core"), Some("1.9"));
        // pinned resolution: the latest a.b.core.1.9.* package
        let pinned = format!("a.b.core.{}", s.pin("stable", "a.b.core").unwrap());
        assert_eq!(
            s.latest_with_prefix(&pinned).unwrap().name,
            "a.b.core.1.9.linux.amd64"
        );
        assert_eq!(s.pin("testing", "a.b.core"), Some("1.10"));
        assert_eq!(s.pin("latest", "a.b.core"), None);
        // the same without building the name
        assert_eq!(
            s.latest_with("a.b.core", Some("1.9")).unwrap().name,
            "a.b.core.1.9.linux.amd64"
        );
        assert_eq!(
            s.latest_with("a.b.core", Some("1")).unwrap().name,
            "a.b.core.1.10.linux.amd64"
        );
        assert!(s.latest_with("a.b.core", Some("1.1")).is_none());
        assert!(s.latest_with("a.b.cor", Some("e.1")).is_none());
        assert!(s.has_pins());
        assert!(s.get("a.b.core.1.9").is_none());
        // every package from a key on, in order
        let from = |k: &str| {
            s.packages_from(std::ops::Bound::Included(&collated_version(k)))
                .map(|(_, p)| p.name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            from("a.b.core.1.9"),
            ["a.b.core.1.9.linux.amd64", "a.b.core.1.10.linux.amd64"]
        );
        assert_eq!(from("a.b.core.1.10"), ["a.b.core.1.10.linux.amd64"]);
        // a full database replaces the pin set
        let mut s = s;
        s.merge_and_save("20200103000000", vec![], PinUpdate::Replace(vec![]))
            .unwrap();
        assert_eq!(s.pins().count(), 0);
        assert!(!s.has_pins());
        let _ = fs::remove_dir_all(&dir);
    }

    fn lib(key: &str, value: &str) -> ldcache::Entry {
        ldcache::Entry {
            flags: 0x303,
            key: key.into(),
            value: value.into(),
            os_version: 0,
            hwcap: 0,
        }
    }

    /// An index as versions before format 3 wrote it.
    /// A `libs` package record whose metadata carries an ld.so.cache.
    fn lib_rec(name: &str, h: u8, soname: &str) -> PackageRecord {
        let cache = ldcache::build(&[lib(soname, &format!("/pkg/main/{name}/lib64/{soname}"))]);
        let meta = format!(
            "{{\"full_name\":\"{name}\",\"ld.so.cache\":\"{}\"}}",
            crate::base64::encode_std(&cache)
        );
        PackageRecord {
            meta: meta.into_bytes(),
            ..rec(name, h)
        }
    }

    #[test]
    fn an_update_brings_its_libraries() {
        let dir = std::env::temp_dir().join(format!("apkg-store-ldso-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut s = Store::load(dir.join("main.linux.amd64.apkgdb"));
        let old = "app-arch.lz4.libs.1.9.4.linux.amd64";
        let new = "app-arch.lz4.libs.1.11.1.linux.amd64";
        s.merge_and_save(
            "20200101000000",
            vec![lib_rec(old, 1, "liblz4.so.1")],
            PinUpdate::Merge(vec![]),
        )
        .unwrap();
        // entries are loaded lazily: load them before the update
        let paths = |s: &Store| {
            s.ldso_entries()
                .map(|e| e.value.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(paths(&s), [format!("/pkg/main/{old}/lib64/liblz4.so.1")]);
        s.merge_and_save(
            "20200102000000",
            vec![lib_rec(new, 2, "liblz4.so.1")],
            PinUpdate::Merge(vec![]),
        )
        .unwrap();
        let got = paths(&s);
        assert_eq!(got.len(), 2);
        assert!(got.contains(&format!("/pkg/main/{new}/lib64/liblz4.so.1")));
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_v2(file: &Path, recs: &[PackageRecord], libs: &[ldcache::Entry], pins: &[Pin]) {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&2u32.to_be_bytes());
        sig::put_varblob(&mut out, b"20200101000000");
        out.extend_from_slice(&(recs.len() as u32).to_be_bytes());
        for r in recs {
            r.write(&mut out);
        }
        out.extend_from_slice(&(libs.len() as u32).to_be_bytes());
        for e in libs {
            out.extend_from_slice(&(e.flags as u32).to_be_bytes());
            out.extend_from_slice(&e.os_version.to_be_bytes());
            out.extend_from_slice(&e.hwcap.to_be_bytes());
            sig::put_varblob(&mut out, e.key.as_bytes());
            sig::put_varblob(&mut out, e.value.as_bytes());
        }
        out.extend_from_slice(&(pins.len() as u32).to_be_bytes());
        for p in pins {
            p.write(&mut out);
        }
        let sum = sig::sha256(&out);
        out.extend_from_slice(&sum);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, out).unwrap();
    }

    fn check_contents(s: &Store) {
        assert_eq!(s.version, "20200101000000");
        assert_eq!(s.len(), 2);
        let p = s.get("c.d.libs.2.linux.amd64").unwrap();
        assert_eq!(p.path, "x/c.d.libs.2.linux.amd64.apkg");
        assert_eq!(p.header, [1, 2, 3]);
        assert_eq!(
            s.read_meta(p).unwrap(),
            b"{\"full_name\":\"c.d.libs.2.linux.amd64\"}"
        );
        assert_eq!(s.pin("stable", "a.b.core"), Some("1.9"));
        let libs: Vec<_> = s.ldso_entries().map(|e| e.key.as_str()).collect();
        assert_eq!(libs, ["liba.so", "libz.so.1"]);
    }

    /// A format 2 index of two packages, two libraries and a pin.
    fn v2_fixture(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("apkg-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("main.linux.amd64.apkgdb");
        write_v2(
            &file,
            &[
                rec("a.b.core.1.9.linux.amd64", 1),
                rec("c.d.libs.2.linux.amd64", 2),
            ],
            &[
                lib("liba.so", "/pkg/main/a/liba.so"),
                lib("libz.so.1", "/pkg/main/z/libz.so.1"),
            ],
            &[pin("stable", "a.b.core", "1.9")],
        );
        (dir, file)
    }

    #[test]
    fn an_older_index_is_read_then_converted() {
        let (dir, file) = v2_fixture("v2");
        let s = Store::load(file.clone());
        check_contents(&s);
        // converted on load: format 3, same contents
        let data = fs::read(&file).unwrap();
        assert_eq!(data[8..12], FORMAT.to_be_bytes());
        let s = Store::load(file.clone());
        assert_eq!(s.format, FORMAT);
        check_contents(&s);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damage_is_found_in_each_section() {
        let (dir, file) = v2_fixture("damage");
        drop(Store::load(file.clone()));
        let good = fs::read(&file).unwrap();
        let head = u64::from_be_bytes(good[12..20].try_into().unwrap()) as usize;
        let damaged = |at: usize| {
            let mut bad = good.clone();
            bad[at] ^= 1;
            fs::write(&file, &bad).unwrap();
            Store::load(file.clone())
        };
        // the head (or its checksum): not used at all
        for at in [9, 14, 30, head / 2, head + 31] {
            assert_eq!(damaged(at).len(), 0, "byte {at}");
        }
        // the ld.so.cache entries: none served, and the next update starts
        // over from an empty index
        let mut s = damaged(head + 32 + 3);
        assert_eq!(s.len(), 2);
        assert_eq!(s.ldso_entries().count(), 0);
        assert!(matches!(
            s.merge_and_save("20200102000000", vec![], PinUpdate::Merge(vec![])),
            Err(Error::Integrity(_))
        ));
        assert!(s.version.is_empty() && !file.exists());
        // the last package's metadata: that package's only
        let mut s = damaged(good.len() - 2);
        let a = s.get("a.b.core.1.9.linux.amd64").unwrap();
        let c = s.get("c.d.libs.2.linux.amd64").unwrap();
        assert!(s.read_meta(a).is_ok());
        assert!(matches!(s.read_meta(c), Err(Error::Integrity(_))));
        assert!(matches!(
            s.merge_and_save("20200102000000", vec![], PinUpdate::Merge(vec![])),
            Err(Error::Integrity(_))
        ));
        assert!(s.version.is_empty() && !file.exists());
        // intact again
        fs::write(&file, &good).unwrap();
        check_contents(&Store::load(file));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_saves_never_install_a_torn_index() {
        let dir = std::env::temp_dir().join(format!("apkg-store-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("main.linux.amd64.apkgdb");
        let threads: Vec<_> = (0..8u8)
            .map(|t| {
                let file = file.clone();
                std::thread::spawn(move || {
                    for i in 0..20u8 {
                        // every writer is its own Store, as separate processes are
                        let mut s = Store::load(file.clone());
                        let recs = (0..50u8)
                            .map(|k| rec(&format!("p{t}.x{k}.core.1.{i}.linux.amd64"), k))
                            .collect();
                        s.merge_and_save(
                            &format!("2020010100{t:02}{i:02}"),
                            recs,
                            PinUpdate::Replace(vec![]),
                        )
                        .unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        Store::try_load(&file).expect("index intact after concurrent saves");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "temporary files left: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_survives_another_process_replacing_the_index() {
        let dir = std::env::temp_dir().join(format!("apkg-store-replace-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("main.linux.amd64.apkgdb");
        let mut writer = Store::load(file.clone());
        writer
            .merge_and_save(
                "20200101000000",
                vec![rec("a.b.core.1.0.linux.amd64", 1)],
                PinUpdate::Replace(vec![]),
            )
            .unwrap();
        // a long-lived reader, as a Db in another process
        let reader = Store::load(file.clone());
        let p = reader.get("a.b.core.1.0.linux.amd64").unwrap();
        // another process renames a different index over the file
        let mut other = Store::empty(file.clone());
        other
            .merge_and_save(
                "20200102000000",
                vec![rec(
                    "zzzzzzzzzzzz.other.package.with.a.longer.name.9.linux.amd64",
                    7,
                )],
                PinUpdate::Replace(vec![]),
            )
            .unwrap();
        assert_eq!(
            reader.read_meta(p).unwrap(),
            b"{\"full_name\":\"a.b.core.1.0.linux.amd64\"}"
        );
        assert_eq!(
            reader.records().unwrap()[0].name,
            "a.b.core.1.0.linux.amd64"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- randomized damage to the local index ----

    /// A current-format index of three packages (one with a library, one
    /// providing paths) and a pin; returns its directory and file.
    fn fuzz_fixture(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("apkg-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let file = dir.join("main.linux.amd64.apkgdb");
        let prov = PackageRecord {
            meta: br#"{"full_name":"e.f.core.3.linux.amd64","provides":{"bin/e":{"mode":493,"size":7},"bin/f":{"symlink":"e"}}}"#.to_vec(),
            ..rec("e.f.core.3.linux.amd64", 3)
        };
        Store::load(file.clone())
            .merge_and_save(
                "20200101000000",
                vec![
                    rec("a.b.core.1.9.linux.amd64", 1),
                    lib_rec("c.d.libs.2.linux.amd64", 2, "libz.so.1"),
                    prov,
                ],
                PinUpdate::Replace(vec![pin("stable", "a.b.core", "1.9")]),
            )
            .unwrap();
        (dir, file)
    }

    /// Everything a loaded index serves, read back; parts that fail their
    /// check come back as `None`.
    #[allow(clippy::type_complexity)]
    fn served(
        s: &Store,
    ) -> (
        Vec<(String, Option<Vec<u8>>)>,
        Vec<String>,
        Option<Vec<String>>,
    ) {
        let mut names: Vec<String> = s.names().map(String::from).collect();
        names.sort();
        let metas = names
            .iter()
            .map(|n| {
                let p = s.get(n).expect("listed");
                (n.clone(), s.read_meta(p).ok())
            })
            .collect();
        let libs = s.ldso_entries().map(|e| e.value.clone()).collect();
        let provided = s
            .provides()
            .map(|t| (0..t.len()).map(|i| t.path(i).to_string()).collect());
        (metas, libs, provided)
    }

    #[test]
    fn random_damage_is_refused_never_served() {
        use crate::provides::fuzz::Rng;
        let (dir, file) = fuzz_fixture("fuzz-damage");
        let good = fs::read(&file).unwrap();
        let want = served(&Store::load(file.clone()));
        assert_eq!(want.0.len(), 3);
        assert!(want.0.iter().all(|(_, m)| m.is_some()));
        assert_eq!(want.1.len(), 1);
        assert_eq!(want.2.as_deref().map(<[String]>::len), Some(2));
        let mut rng = Rng::new(15);
        let start = std::time::Instant::now();
        for case in 0..1_500 {
            let mut bad = good.clone();
            rng.mutate(&mut bad);
            fs::write(&file, &bad).unwrap();
            let s = Store::load(file.clone());
            if s.len() == 0 {
                continue; // refused as a whole: downloaded again
            }
            // what is served is what was saved; a damaged part is not
            // served at all
            let (metas, libs, provided) = served(&s);
            assert_eq!(metas.len(), want.0.len(), "case {case}");
            for ((n, m), (wn, wm)) in metas.iter().zip(&want.0) {
                assert_eq!(n, wn, "case {case}");
                assert!(m.is_none() || m == wm, "case {case}: {n} metadata");
            }
            assert!(libs.is_empty() || libs == want.1, "case {case}");
            assert!(provided.is_none() || provided == want.2, "case {case}");
        }
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_rewritten_head_with_its_checksum_is_parsed_safely() {
        // whoever owns the data directory can rewrite the head and its
        // (unkeyed) checksum: decoding it must not panic either
        use crate::provides::fuzz::Rng;
        let (dir, file) = fuzz_fixture("fuzz-forged");
        let good = fs::read(&file).unwrap();
        let head = u64::from_be_bytes(good[12..20].try_into().unwrap()) as usize;
        let mut rng = Rng::new(16);
        let (mut loaded, mut forged) = (0, 0);
        for case in 0..3_000 {
            let mut bad = good.clone();
            // same length: the head stays where the preamble says
            for _ in 0..1 + rng.below(4) {
                let i = PREAMBLE + rng.below(head - PREAMBLE);
                match rng.below(3) {
                    0 => bad[i] ^= 1 << rng.below(8),
                    1 => bad[i] = *rng.pick(&[0, 1, 0x7f, 0x80, 0xff]),
                    _ => {
                        let i = i.min(head - 8);
                        let v: u64 = *rng.pick(&[0, 1, u32::MAX as u64, u64::MAX, 1 << 40]);
                        bad[i..i + 8].copy_from_slice(&v.to_be_bytes());
                    }
                }
            }
            let sum = sig::sha256(&bad[..head]);
            bad[head..head + 32].copy_from_slice(&sum);
            fs::write(&file, &bad).unwrap();
            let s = Store::load(file.clone());
            if s.len() == 0 {
                continue;
            }
            loaded += 1;
            // section lengths up to 2^64 included: refused before any
            // allocation, never an abort
            let too_long = |len: u64| len > bad.len() as u64;
            if matches!(s.ldso_src, LdsoSrc::File { len, .. } if too_long(len))
                || s.prov_src.is_some_and(|sec| too_long(sec.len))
            {
                forged += 1;
            }
            let _ = served(&s);
            for n in ["a.b.core", "c.d", "e", ""] {
                let _ = s.latest_with_prefix(n);
                let _ = s.latest_with(n, s.pin("stable", n));
            }
            let _ = (s.records(), case);
        }
        assert!(loaded > 100, "{loaded} loaded");
        assert!(forged > 0, "no over-long section was tried");
        let _ = fs::remove_dir_all(&dir);
    }
}
