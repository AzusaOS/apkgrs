//! Paths that packages provide: the `provides` object of their metadata
//! (`bin/python3`, `lib64/libz.so.1`, `man/man1/ls.1`, ...), indexed so
//! that "which package has this file" and "what is there under this
//! prefix" are answered without reading any package.
//!
//! * The local index keeps a section with every provided path, sorted by
//!   bytes, each with its providers.
//! * [`Db::provided`](crate::Db::provided) and
//!   [`Db::list_provided`](crate::Db::list_provided) query it.
//! * The daemon answers the same queries with an ioctl on any file or
//!   directory of its mount: the wire format is in `docs/ioctl.md`;
//!   [`query`], [`list`] and [`packages`] are a client.
//! * [`handle_ioctl`] answers a request from its bytes: a filesystem
//!   serving packages other than through [`crate::fuse`] (another FUSE
//!   stack, a container runtime, a 9p server) can answer the same ioctls
//!   in its own namespace, and clients work unchanged.

use std::borrow::Cow;
use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::json::Value;
use crate::sig::{self, Cursor};

/// One provided path, as answered by a query.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Provided {
    /// Path inside the package, e.g. `bin/python3`. A directory collapsed
    /// by a listing ends with `/`.
    pub path: String,
    /// Full name of the package that has it, e.g.
    /// `dev-lang.python.core.3.12.8.linux.amd64`; empty for a collapsed
    /// directory.
    pub package: String,
    /// `st_mode`: file type and permission bits.
    pub mode: u32,
    /// Size in bytes (the target's length for a symlink).
    pub size: u64,
    /// Target of a symlink.
    pub symlink: Option<String>,
    /// The package is the version its name resolves to (pins included).
    /// False when only another version has the path: the newest of them
    /// is given then. Packages converted by the Go tools list no symlinks,
    /// so a file their current version has as a symlink can be found only
    /// in an older version that had it as a file.
    pub current: bool,
}

const S_IFMT: u32 = 0o170000;
pub(crate) const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
pub(crate) const S_IFLNK: u32 = 0o120000;
const S_IFBLK: u32 = 0o060000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;
const S_IFSOCK: u32 = 0o140000;

/// A Go `os.FileMode` (as package metadata stores modes) as `st_mode`.
pub(crate) fn posix_mode(go: u64) -> u32 {
    let bit = |n: u32| go & (1u64 << n) != 0;
    let mut m = (go & 0o777) as u32;
    if bit(23) {
        m |= 0o4000;
    }
    if bit(22) {
        m |= 0o2000;
    }
    if bit(20) {
        m |= 0o1000;
    }
    m | if bit(31) {
        S_IFDIR
    } else if bit(27) {
        S_IFLNK
    } else if bit(26) {
        if bit(21) { S_IFCHR } else { S_IFBLK }
    } else if bit(25) {
        S_IFIFO
    } else if bit(24) {
        S_IFSOCK
    } else {
        S_IFREG
    }
}

/// Whether `mode` is a directory.
pub fn is_dir(mode: u32) -> bool {
    mode & S_IFMT == S_IFDIR
}

/// One package, as listed by [`Db::list_packages`](crate::Db::list_packages).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageInfo {
    /// Full name, e.g. `dev-lang.python.core.3.12.8.linux.amd64`.
    pub name: String,
    /// Name without version, os and arch: `dev-lang.python.core`.
    pub base: String,
    /// Size of the package file in bytes.
    pub size: u64,
    /// The version `base` resolves to (pins and unsigned images
    /// included).
    pub current: bool,
    /// An unsigned image (see [`Config::unsigned`](crate::Config::unsigned)).
    pub unsigned: bool,
}

/// One loaded database, as listed by [`Db::databases`](crate::Db::databases).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatabaseInfo {
    /// Database name, e.g. `main`.
    pub name: String,
    /// Platform, e.g. `linux.amd64`.
    pub archos: crate::ArchOs,
    /// Version stamp (`YYYYMMDDhhmmss`) of the database; empty when none
    /// was downloaded yet.
    pub version: String,
    /// Number of packages (all versions).
    pub packages: u64,
    /// The host platform's database: the one `/pkg/<name>` serves (others
    /// are reached with a `.os.arch` suffix).
    pub primary: bool,
}

// ---- the index section ---------------------------------------------------

/// One provider of a path, while an index is built.
pub(crate) struct Source {
    /// Position of the package in the index records.
    pub rec: u32,
    pub mode: u32,
    pub size: u64,
    pub target: String,
}

/// Add what the metadata of record `rec` provides to `into`.
pub(crate) fn collect(meta: &Value, rec: u32, into: &mut BTreeMap<String, Vec<Source>>) {
    let Some(list) = meta.get("provides").and_then(Value::as_object) else {
        return;
    };
    for (path, v) in list {
        if path.is_empty() || path.len() > MAX_PATH {
            continue;
        }
        let src = if let Some(t) = v.get("symlink").and_then(Value::as_str) {
            Source {
                rec,
                mode: S_IFLNK | 0o777,
                size: t.len() as u64,
                target: t.to_string(),
            }
        } else {
            Source {
                rec,
                mode: posix_mode(v.get("mode").and_then(Value::as_u64).unwrap_or(0)),
                size: v.get("size").and_then(Value::as_u64).unwrap_or(0),
                target: String::new(),
            }
        };
        into.entry(path.clone()).or_default().push(src);
    }
}

/// Longest path or name kept (and accepted in a query).
pub(crate) const MAX_PATH: usize = 4096;

/// Encode the section: per path (in byte order), `varblob path`,
/// `u16 count`, then per provider `u32 record`, `u32 mode`, `u64 size`,
/// `varblob symlink target`. Big-endian, like the rest of the index.
pub(crate) fn encode(map: &BTreeMap<String, Vec<Source>>) -> (u32, Vec<u8>) {
    let mut out = Vec::new();
    let mut count = 0u32;
    for (path, srcs) in map {
        let srcs = &srcs[..srcs.len().min(u16::MAX as usize)];
        sig::put_varblob(&mut out, path.as_bytes());
        out.extend_from_slice(&(srcs.len() as u16).to_be_bytes());
        for s in srcs {
            out.extend_from_slice(&s.rec.to_be_bytes());
            out.extend_from_slice(&s.mode.to_be_bytes());
            out.extend_from_slice(&s.size.to_be_bytes());
            sig::put_varblob(&mut out, s.target.as_bytes());
        }
        count += 1;
    }
    (count, out)
}

/// The decoded section: its bytes, and where each path starts. Memory is
/// about the section's size; lookups are binary searches.
#[derive(Debug, Default)]
pub(crate) struct Table {
    raw: Vec<u8>,
    offs: Vec<u32>,
}

/// One provider read from a [`Table`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry<'a> {
    pub rec: u32,
    pub mode: u32,
    pub size: u64,
    pub target: &'a str,
}

impl Table {
    /// Check `raw` (already checksummed) holds `count` well-formed paths
    /// in strictly increasing order, `records` packages being known.
    pub(crate) fn decode(count: u32, raw: Vec<u8>, records: usize) -> Result<Table> {
        let bad = |what: &str| Error::Format(format!("provides section: {what}"));
        // `count` comes from the local index, which whoever owns the data
        // directory can rewrite (checksum included): reserve no more than
        // the paths the bytes can hold (3 bytes at least each), so that a
        // forged count fails at the end of the data instead of asking for
        // gigabytes first
        let mut offs = Vec::with_capacity((count as usize).min(raw.len() / 3));
        let mut c = Cursor::new(&raw);
        let mut prev: &[u8] = &[];
        for i in 0..count {
            if c.position() > u32::MAX as usize {
                return Err(bad("too large"));
            }
            offs.push(c.position() as u32);
            let path = c.varblob(MAX_PATH as u64)?;
            if std::str::from_utf8(path).is_err() || (i > 0 && path <= prev) {
                return Err(bad("bad path"));
            }
            prev = path;
            let n = u16::from_be_bytes(c.take(2)?.try_into().unwrap());
            for _ in 0..n {
                let rec = c.u32_be()?;
                c.take(12)?;
                let t = c.varblob(MAX_PATH as u64)?;
                if rec as usize >= records || std::str::from_utf8(t).is_err() {
                    return Err(bad("bad provider"));
                }
            }
        }
        if c.remaining() != 0 {
            return Err(bad("trailing data"));
        }
        Ok(Table { raw, offs })
    }

    pub(crate) fn len(&self) -> usize {
        self.offs.len()
    }

    fn cursor(&self, i: usize) -> (&str, Cursor<'_>) {
        let mut c = Cursor::new(&self.raw);
        c.take(self.offs[i] as usize).expect("checked at decode");
        let p = c.varblob(MAX_PATH as u64).expect("checked at decode");
        (std::str::from_utf8(p).expect("checked at decode"), c)
    }

    /// Path number `i`.
    pub(crate) fn path(&self, i: usize) -> &str {
        self.cursor(i).0
    }

    /// Providers of path number `i`.
    pub(crate) fn entries(&self, i: usize) -> Vec<Entry<'_>> {
        let (_, mut c) = self.cursor(i);
        let n = u16::from_be_bytes(c.take(2).expect("checked").try_into().unwrap());
        (0..n)
            .map(|_| {
                let rec = c.u32_be().expect("checked");
                let mode = c.u32_be().expect("checked");
                let size = c.u64_be().expect("checked");
                let t = c.varblob(MAX_PATH as u64).expect("checked");
                Entry {
                    rec,
                    mode,
                    size,
                    target: std::str::from_utf8(t).expect("checked"),
                }
            })
            .collect()
    }

    /// First path `>= key` (byte order), or `len()`.
    pub(crate) fn lower_bound(&self, key: &str) -> usize {
        self.offs
            .partition_point(|&o| self.path_at(o).as_bytes() < key.as_bytes())
    }

    /// First path `> key`, or `len()`.
    pub(crate) fn upper_bound(&self, key: &str) -> usize {
        self.offs
            .partition_point(|&o| self.path_at(o).as_bytes() <= key.as_bytes())
    }

    fn path_at(&self, off: u32) -> &str {
        let mut c = Cursor::new(&self.raw[off as usize..]);
        std::str::from_utf8(c.varblob(MAX_PATH as u64).expect("checked")).expect("checked")
    }

    /// Index of `path`, if provided.
    pub(crate) fn find(&self, path: &str) -> Option<usize> {
        let i = self.lower_bound(path);
        (i < self.len() && self.path(i) == path).then_some(i)
    }
}

/// The smallest string greater than every string starting with `dir`
/// (which ends with `/`): skips a collapsed directory.
pub(crate) fn past_dir(dir: &str) -> String {
    debug_assert!(dir.ends_with('/'));
    // '/' + 1 == '0'
    format!("{}0", &dir[..dir.len() - 1])
}

// ---- the ioctl wire format -------------------------------------------------

/// ioctl type byte of the apkg requests.
pub const IOC_TYPE: u8 = b'a';
/// Request number: providers of an exact path.
pub const IOC_PROVIDES: u8 = 1;
/// Request number: paths starting with a prefix.
pub const IOC_LIST: u8 = 2;
/// Request number: packages whose full name starts with a prefix.
pub const IOC_PACKAGES: u8 = 3;
/// Request number: the loaded databases.
pub const IOC_DATABASES: u8 = 4;
/// Request number: the daemon's status, as (key, value) entries (see
/// [`Db::status`](crate::Db::status)).
pub const IOC_STATUS: u8 = 5;
/// [`IOC_LIST`] request flag: cut paths after the next `/` past the
/// prefix, listing each such directory once (`man/` → `man/man1/`, ...).
pub const LIST_COLLAPSE: u32 = 1;
/// [`IOC_PACKAGES`] request flag: every version, not only the current one.
pub const PACKAGES_ALL: u32 = 1;
/// Entry flag: [`Provided::current`] / [`PackageInfo::current`].
pub const ENTRY_CURRENT: u16 = 1;
/// Entry flag: [`PackageInfo::unsigned`].
pub const ENTRY_UNSIGNED: u16 = 2;
/// Entry flag: [`DatabaseInfo::primary`] (the same bit as
/// [`ENTRY_CURRENT`], in [`IOC_DATABASES`] replies).
pub const ENTRY_PRIMARY: u16 = 1;
/// Reply flag: more entries follow (resume a listing after the last path
/// or name returned; for [`IOC_PROVIDES`], the buffer was too small for
/// all).
pub const REPLY_MORE: u32 = 1;
/// Largest buffer an ioctl number can describe (14 bits of size).
pub const MAX_BUF: usize = (1 << 14) - 1;

/// The ioctl number of request `nr` on a buffer of `size` bytes:
/// `_IOWR('a', nr, char[size])` (the asm-generic encoding, as on x86 and
/// arm).
pub fn ioc(nr: u8, size: usize) -> u32 {
    const IOC_READ_WRITE: u32 = 3;
    (IOC_READ_WRITE << 30)
        | (((size as u32) & 0x3fff) << 16)
        | (u32::from(IOC_TYPE) << 8)
        | u32::from(nr)
}

/// A decoded request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Req<'a> {
    pub flags: u32,
    /// Path, prefix or name.
    pub query: &'a str,
    /// Path or name to resume a listing after; empty: from the start.
    pub after: &'a str,
    /// Platform of the database to ask, e.g. `linux.arm64`; empty: the
    /// host's.
    pub platform: &'a str,
}

/// Split a request: `u32 flags`, `u32 0`, then NUL-terminated strings:
/// the query, the key to resume after, the platform. The query must be
/// terminated; missing strings after it are empty.
pub(crate) fn parse_request(buf: &[u8]) -> Option<Req<'_>> {
    let flags = u32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let rest = buf.get(8..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    let query = std::str::from_utf8(&rest[..end]).ok()?;
    let mut more = rest[end + 1..].split(|&b| b == 0);
    let mut next = || {
        more.next()
            .and_then(|s| std::str::from_utf8(s).ok())
            .unwrap_or("")
    };
    let after = next();
    let platform = next();
    Some(Req {
        flags,
        query,
        after,
        platform,
    })
}

/// Build a request buffer of `size` bytes; `platform` empty for the
/// host's database.
pub fn request(
    flags: u32,
    query: &str,
    after: &str,
    platform: &str,
    size: usize,
) -> Option<Vec<u8>> {
    let mut b = Vec::with_capacity(size);
    b.extend_from_slice(&flags.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    for s in [query, after, platform] {
        if s.contains('\0') {
            return None;
        }
        b.extend_from_slice(s.as_bytes());
        b.push(0);
    }
    if b.len() > size {
        return None;
    }
    b.resize(size, 0);
    Some(b)
}

/// Size of the reply header (`u32 count`, `u32 flags`).
const REPLY_HEAD: usize = 8;
/// Size of an entry's fixed part.
const ENTRY_HEAD: usize = 24;

/// One reply entry as sent: three strings, a mode, a size and flags.
/// Provided paths send (path, package, symlink target); packages send
/// (full name, name without version, "") with mode 0; databases send
/// (platform, name, version) with the package count as size.
struct Wire<'a> {
    strs: [Cow<'a, str>; 3],
    mode: u32,
    size: u64,
    flags: u16,
}

impl<'a> From<&'a Provided> for Wire<'a> {
    fn from(p: &'a Provided) -> Wire<'a> {
        Wire {
            strs: [
                Cow::Borrowed(&p.path),
                Cow::Borrowed(&p.package),
                Cow::Borrowed(p.symlink.as_deref().unwrap_or("")),
            ],
            mode: p.mode,
            size: p.size,
            flags: if p.current { ENTRY_CURRENT } else { 0 },
        }
    }
}

impl<'a> From<&'a PackageInfo> for Wire<'a> {
    fn from(p: &'a PackageInfo) -> Wire<'a> {
        let mut flags = 0;
        if p.current {
            flags |= ENTRY_CURRENT;
        }
        if p.unsigned {
            flags |= ENTRY_UNSIGNED;
        }
        Wire {
            strs: [
                Cow::Borrowed(&p.name),
                Cow::Borrowed(&p.base),
                Cow::Borrowed(""),
            ],
            mode: 0,
            size: p.size,
            flags,
        }
    }
}

/// A status entry: (key, value).
impl<'a> From<&'a (&'static str, String)> for Wire<'a> {
    fn from(kv: &'a (&'static str, String)) -> Wire<'a> {
        Wire {
            strs: [Cow::Borrowed(kv.0), Cow::Borrowed(&kv.1), Cow::Borrowed("")],
            mode: 0,
            size: 0,
            flags: 0,
        }
    }
}

impl<'a> From<&'a DatabaseInfo> for Wire<'a> {
    fn from(d: &'a DatabaseInfo) -> Wire<'a> {
        Wire {
            strs: [
                Cow::Owned(d.archos.to_string()),
                Cow::Borrowed(&d.name),
                Cow::Borrowed(&d.version),
            ],
            mode: 0,
            size: d.packages,
            flags: if d.primary { ENTRY_PRIMARY } else { 0 },
        }
    }
}

/// Writes a reply into at most `cap` bytes: a header, then entries, each
/// 8-byte aligned: `u32 length` (to the next entry), `u32 mode`,
/// `u64 size`, `u16` lengths of the three strings, `u16 flags`
/// ([`ENTRY_CURRENT`], [`ENTRY_UNSIGNED`]), then the three strings, each
/// NUL-terminated. Native byte order.
pub(crate) struct Reply {
    buf: Vec<u8>,
    cap: usize,
    count: u32,
}

impl Reply {
    pub(crate) fn new(cap: usize) -> Reply {
        let mut buf = Vec::with_capacity(cap.min(MAX_BUF));
        buf.resize(REPLY_HEAD, 0);
        Reply { buf, cap, count: 0 }
    }

    /// Append an entry; false (and nothing written) when it doesn't fit.
    fn push<'a>(&mut self, e: impl Into<Wire<'a>>) -> bool {
        let e = e.into();
        let strings: usize = e.strs.iter().map(|s| s.len() + 1).sum();
        let len = (ENTRY_HEAD + strings).next_multiple_of(8);
        if self.buf.len() + len > self.cap || e.strs.iter().any(|s| s.len() > u16::MAX as usize) {
            return false;
        }
        let b = &mut self.buf;
        let start = b.len();
        b.extend_from_slice(&(len as u32).to_ne_bytes());
        b.extend_from_slice(&e.mode.to_ne_bytes());
        b.extend_from_slice(&e.size.to_ne_bytes());
        for s in &e.strs {
            b.extend_from_slice(&(s.len() as u16).to_ne_bytes());
        }
        b.extend_from_slice(&e.flags.to_ne_bytes());
        for s in &e.strs {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        b.resize(start + len, 0);
        self.count += 1;
        true
    }

    pub(crate) fn count(&self) -> u32 {
        self.count
    }

    pub(crate) fn finish(mut self, more: bool) -> Vec<u8> {
        self.buf[..4].copy_from_slice(&self.count.to_ne_bytes());
        let flags = if more { REPLY_MORE } else { 0 };
        self.buf[4..8].copy_from_slice(&flags.to_ne_bytes());
        self.buf
    }
}

/// Decode a reply into its entries (strings, mode, size, flags), and
/// whether more follow.
#[allow(clippy::type_complexity)]
fn parse_raw(buf: &[u8]) -> Option<(Vec<([String; 3], u32, u64, u16)>, bool)> {
    let u16_at = |o: usize| Some(u16::from_ne_bytes(buf.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_ne_bytes(buf.get(o..o + 4)?.try_into().ok()?));
    let count = u32_at(0)?;
    let more = u32_at(4)? & REPLY_MORE != 0;
    let mut out = Vec::new();
    let mut o = REPLY_HEAD;
    for _ in 0..count {
        let len = u32_at(o)? as usize;
        if len < ENTRY_HEAD || o + len > buf.len() {
            return None;
        }
        let mode = u32_at(o + 4)?;
        let size = u64::from_ne_bytes(buf.get(o + 8..o + 16)?.try_into().ok()?);
        let flags = u16_at(o + 22)?;
        let mut s = o + ENTRY_HEAD;
        let mut strs: [String; 3] = Default::default();
        for (k, out) in strs.iter_mut().enumerate() {
            let l = u16_at(o + 16 + 2 * k)? as usize;
            *out = std::str::from_utf8(buf.get(s..s + l)?).ok()?.to_string();
            s += l + 1;
        }
        if s > o + len {
            return None;
        }
        out.push((strs, mode, size, flags));
        o += len;
    }
    Some((out, more))
}

/// Decode an [`IOC_PROVIDES`] or [`IOC_LIST`] reply: its entries, and
/// whether more follow.
pub fn parse_reply(buf: &[u8]) -> Option<(Vec<Provided>, bool)> {
    let (raw, more) = parse_raw(buf)?;
    let list = raw
        .into_iter()
        .map(|([path, package, target], mode, size, flags)| Provided {
            path,
            package,
            mode,
            size,
            symlink: (!target.is_empty()).then_some(target),
            current: flags & ENTRY_CURRENT != 0,
        })
        .collect();
    Some((list, more))
}

/// Decode an [`IOC_PACKAGES`] reply: its entries, and whether more
/// follow.
pub fn parse_packages(buf: &[u8]) -> Option<(Vec<PackageInfo>, bool)> {
    let (raw, more) = parse_raw(buf)?;
    let list = raw
        .into_iter()
        .map(|([name, base, _], _, size, flags)| PackageInfo {
            name,
            base,
            size,
            current: flags & ENTRY_CURRENT != 0,
            unsigned: flags & ENTRY_UNSIGNED != 0,
        })
        .collect();
    Some((list, more))
}

/// Decode an [`IOC_DATABASES`] reply: its entries, and whether more
/// follow.
pub fn parse_databases(buf: &[u8]) -> Option<(Vec<DatabaseInfo>, bool)> {
    let (raw, more) = parse_raw(buf)?;
    let list = raw
        .into_iter()
        .map(|([archos, name, version], _, size, flags)| {
            Some(DatabaseInfo {
                name,
                archos: crate::ArchOs::parse(&archos)?,
                version,
                packages: size,
                primary: flags & ENTRY_PRIMARY != 0,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some((list, more))
}

/// Answer an apkg ioctl from `db`: `cmd` is the request number as the
/// caller sent it, `input` the bytes it wrote (the buffer, `_IOC_SIZE(cmd)`
/// bytes), `out_size` how many bytes it reads back (the same).
///
/// Returns the reply to copy back to the caller (at most `out_size`
/// bytes), or an errno: `ENOTTY` for a request that isn't an apkg one
/// (pass those on to whatever else handles ioctls), else as
/// `docs/ioctl.md` describes.
pub fn handle_ioctl(
    db: &crate::Db,
    cmd: u32,
    input: &[u8],
    out_size: usize,
) -> std::result::Result<Vec<u8>, i32> {
    const ENOTTY: i32 = 25;
    let (dir, ty, nr) = (cmd >> 30, (cmd >> 8) & 0xff, (cmd & 0xff) as u8);
    if ty != u32::from(IOC_TYPE) || dir != 3 {
        return Err(ENOTTY);
    }
    serve(db, nr, input, out_size.min(MAX_BUF))
}

/// Answer request `nr` with input `input`, in at most `cap` bytes; `Err`
/// is an errno.
pub(crate) fn serve(
    db: &crate::Db,
    nr: u8,
    input: &[u8],
    cap: usize,
) -> std::result::Result<Vec<u8>, i32> {
    const ENOENT: i32 = 2;
    const ENXIO: i32 = 6;
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    const ENOTTY: i32 = 25;
    let Req {
        flags,
        query,
        after,
        platform,
    } = parse_request(input).ok_or(EINVAL)?;
    if query.len() > MAX_PATH || after.len() > MAX_PATH {
        return Err(EINVAL);
    }

    // the database asked: loaded (and downloaded) on first use
    let archos = if platform.is_empty() {
        db.archos()
    } else {
        crate::ArchOs::parse(platform).ok_or(EINVAL)?
    };
    let err = |e: Error| {
        // no such database in the repository
        if e.is_not_found() || e.status_code().is_some_and(|c| (400..500).contains(&c)) {
            ENXIO
        } else {
            e.errno()
        }
    };
    // ask a listing for one entry more than could possibly fit, to know
    // whether there are more
    let limit = cap / (ENTRY_HEAD + 8) + 1;
    let mut reply = Reply::new(cap);
    let more = match nr {
        IOC_PROVIDES => {
            let all = db.provided(archos, query).map_err(err)?;
            if all.is_empty() {
                return Err(ENOENT);
            }
            !all.iter().all(|p| reply.push(p))
        }
        IOC_LIST => {
            let list = db
                .list_provided(archos, query, after, flags & LIST_COLLAPSE != 0, limit)
                .map_err(err)?;
            let fit = list.iter().all(|p| reply.push(p));
            !fit || list.len() >= limit
        }
        IOC_PACKAGES => {
            let list = db
                .list_packages(archos, query, after, flags & PACKAGES_ALL != 0, limit)
                .map_err(err)?;
            let fit = list.iter().all(|p| reply.push(p));
            !fit || list.len() >= limit
        }
        IOC_DATABASES => {
            // few: no limit, `after` is the platform to resume after
            let list: Vec<_> = db
                .databases()
                .into_iter()
                .filter(|d| after.is_empty() || d.archos.to_string().as_str() > after)
                .collect();
            !list.iter().all(|d| reply.push(d))
        }
        IOC_STATUS => {
            // a handful of short entries: no paging
            let st = db.status();
            !st.iter().all(|kv| reply.push(kv))
        }
        _ => return Err(ENOTTY),
    };
    // nothing fit, or not even the reply header (which must not be written
    // past the caller's buffer)
    if (more && reply.count() == 0) || cap < REPLY_HEAD {
        return Err(ERANGE);
    }
    Ok(reply.finish(more))
}

// ---- client ----------------------------------------------------------------

/// Buffer size the client uses.
#[cfg(feature = "fuse")]
const CLIENT_BUF: usize = MAX_BUF & !7; // 16 KiB - 8

#[cfg(feature = "fuse")]
fn ioctl(mount: &std::path::Path, nr: u8, req: &mut [u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let open = |p: &std::path::Path| std::fs::File::open(p);
    let call = |f: &std::fs::File, req: &mut [u8]| -> std::io::Result<()> {
        // SAFETY: the fd is open for the call; the request reads and
        // writes `req.len()` bytes, as its number says.
        let h = unsafe { oscall::BorrowedHandle::borrow_raw(f.as_raw_fd()) };
        let r =
            unsafe { oscall::io::unix::ioctl(h, ioc(nr, req.len()) as _, req.as_mut_ptr().cast()) };
        r.map(|_| ()).map_err(std::io::Error::from)
    };
    let f = open(mount)?;
    match call(&f, req) {
        // an overlay on the mount answers for itself: ask the package
        // tree under it (`<base>/.<db>-ro`)
        Err(e) if e.raw_os_error() == Some(25) => {
            let (Some(dir), Some(name)) = (mount.parent(), mount.file_name()) else {
                return Err(e);
            };
            let ro = dir.join(format!(".{}-ro", name.to_string_lossy()));
            match open(&ro) {
                Ok(f) => call(&f, req),
                Err(_) => Err(e),
            }
        }
        r => r,
    }
}

/// Decodes one page of a reply: its entries, and whether more follow.
#[cfg(feature = "fuse")]
type PageParser<T> = fn(&[u8]) -> Option<(Vec<T>, bool)>;

/// Run a paged listing to the end: `key` gives the resume point of an
/// entry.
#[cfg(feature = "fuse")]
#[allow(clippy::too_many_arguments)]
fn paged<T>(
    mount: &std::path::Path,
    nr: u8,
    flags: u32,
    prefix: &str,
    platform: Option<crate::ArchOs>,
    parse: PageParser<T>,
    key: fn(&T) -> String,
) -> std::io::Result<Vec<T>> {
    let platform = platform.map(|a| a.to_string()).unwrap_or_default();
    let mut out: Vec<T> = Vec::new();
    loop {
        let after = out.last().map(key).unwrap_or_default();
        let mut req = request(flags, prefix, &after, &platform, CLIENT_BUF)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        ioctl(mount, nr, &mut req)?;
        let (page, more) = parse(&req).ok_or(std::io::ErrorKind::InvalidData)?;
        let progress = !page.is_empty();
        out.extend(page);
        if !more || !progress {
            return Ok(out);
        }
    }
}

/// Ask the daemon mounted on `mount` (e.g. `/pkg/main`) which packages
/// of `platform`'s database (`None`: the daemon's host platform) provide
/// `path`, best first. `NotFound` when none does.
#[cfg(feature = "fuse")]
pub fn query(
    mount: &std::path::Path,
    platform: Option<crate::ArchOs>,
    path: &str,
) -> std::io::Result<Vec<Provided>> {
    let platform = platform.map(|a| a.to_string()).unwrap_or_default();
    let mut req =
        request(0, path, "", &platform, CLIENT_BUF).ok_or(std::io::ErrorKind::InvalidInput)?;
    ioctl(mount, IOC_PROVIDES, &mut req)?;
    let (list, _) = parse_reply(&req).ok_or(std::io::ErrorKind::InvalidData)?;
    Ok(list)
}

/// Ask the daemon mounted on `mount` for every path starting with
/// `prefix` in `platform`'s database (see [`LIST_COLLAPSE`] for
/// `collapse`), with its best provider, in byte order.
#[cfg(feature = "fuse")]
pub fn list(
    mount: &std::path::Path,
    platform: Option<crate::ArchOs>,
    prefix: &str,
    collapse: bool,
) -> std::io::Result<Vec<Provided>> {
    let flags = if collapse { LIST_COLLAPSE } else { 0 };
    paged(mount, IOC_LIST, flags, prefix, platform, parse_reply, |p| {
        p.path.clone()
    })
}

/// Decode an [`IOC_STATUS`] reply: its (key, value) entries.
pub fn parse_status(buf: &[u8]) -> Option<Vec<(String, String)>> {
    let (raw, _) = parse_raw(buf)?;
    Some(raw.into_iter().map(|([k, v, _], ..)| (k, v)).collect())
}

/// Ask the daemon mounted on `mount` for its status: (key, value) pairs,
/// `version` and `build` first (see [`Db::status`](crate::Db::status)). A
/// daemon older than this request fails it with `ENOTTY`.
#[cfg(feature = "fuse")]
pub fn status(mount: &std::path::Path) -> std::io::Result<Vec<(String, String)>> {
    let mut req = request(0, "", "", "", CLIENT_BUF).ok_or(std::io::ErrorKind::InvalidInput)?;
    ioctl(mount, IOC_STATUS, &mut req)?;
    parse_status(&req).ok_or_else(|| std::io::ErrorKind::InvalidData.into())
}

/// Ask the daemon mounted on `mount` for its loaded databases.
#[cfg(feature = "fuse")]
pub fn databases(mount: &std::path::Path) -> std::io::Result<Vec<DatabaseInfo>> {
    let mut out: Vec<DatabaseInfo> = Vec::new();
    loop {
        let after = out.last().map(|d| d.archos.to_string()).unwrap_or_default();
        let mut req =
            request(0, "", &after, "", CLIENT_BUF).ok_or(std::io::ErrorKind::InvalidInput)?;
        ioctl(mount, IOC_DATABASES, &mut req)?;
        let (page, more) = parse_databases(&req).ok_or(std::io::ErrorKind::InvalidData)?;
        let progress = !page.is_empty();
        out.extend(page);
        if !more || !progress {
            return Ok(out);
        }
    }
}

/// Ask the daemon mounted on `mount` for the packages of `platform`'s
/// database whose full name starts with `prefix`, in version order: the
/// current version of each, or with `all` every version.
#[cfg(feature = "fuse")]
pub fn packages(
    mount: &std::path::Path,
    platform: Option<crate::ArchOs>,
    prefix: &str,
    all: bool,
) -> std::io::Result<Vec<PackageInfo>> {
    let flags = if all { PACKAGES_ALL } else { 0 };
    paged(
        mount,
        IOC_PACKAGES,
        flags,
        prefix,
        platform,
        parse_packages,
        |p| p.name.clone(),
    )
}

/// The databases a query with no platform given should cover, in order:
/// the host platform's, then its OS's `any` architecture, then `any.any`
/// (architecture-independent packages).
pub fn default_platforms() -> Vec<crate::ArchOs> {
    use crate::{Arch, ArchOs, Os};
    let host = ArchOs::host();
    let mut v = vec![host];
    for ao in [
        ArchOs::new(host.os, Arch::Any),
        ArchOs::new(Os::Any, Arch::Any),
    ] {
        if !v.contains(&ao) {
            v.push(ao);
        }
    }
    v
}

/// A small deterministic PRNG and input generators for the randomized
/// robustness tests (no dependency: a fixed seed reproduces a failure).
#[cfg(test)]
pub(crate) mod fuzz {
    /// xorshift64*: fast, and good enough to vary test inputs.
    pub(crate) struct Rng(u64);

    impl Rng {
        pub(crate) fn new(seed: u64) -> Rng {
            Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
        }

        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// A number in `0..n` (`n` > 0).
        pub(crate) fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        /// True one time in `n`.
        pub(crate) fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }

        pub(crate) fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len())]
        }

        pub(crate) fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.next() as u8).collect()
        }

        /// A string of up to `max` characters, mostly like a path or a
        /// package name, with now and then NULs, multi-byte characters,
        /// dots and slashes in odd places.
        pub(crate) fn string(&mut self, max: usize) -> String {
            const PARTS: &[&str] = &[
                "a", "b", "z", "0", "1", "9", "12", ".", "/", "-", "_", "bin", "lib", "man",
                "linux", "amd64", "arm64", "386", "any", "darwin", "riscv64", "core", "libs",
                "python", "é", "日本", "\u{fffd}", "\0", " ", "\n", "%", "&", "=", "?",
            ];
            let n = self.below(max + 1);
            let mut s = String::new();
            while s.chars().count() < n {
                s.push_str(self.pick::<&str>(PARTS));
            }
            s
        }

        /// Damage `buf` a few times: flip, overwrite with a notable value,
        /// insert, delete, truncate or extend.
        pub(crate) fn mutate(&mut self, buf: &mut Vec<u8>) {
            for _ in 0..1 + self.below(4) {
                let len = buf.len();
                match self.below(7) {
                    0 if len > 0 => {
                        let i = self.below(len);
                        buf[i] ^= 1 << self.below(8);
                    }
                    1 if len > 0 => {
                        let i = self.below(len);
                        buf[i] = *self.pick(&[0, 1, 0x7f, 0x80, 0xff, b'.', b'/']);
                    }
                    2 if len >= 4 => {
                        // a forged count or length
                        let i = self.below(len - 3);
                        let v: u32 = *self.pick(&[0, 1, 23, 24, 0xffff, u32::MAX, 1 << 31]);
                        buf[i..i + 4].copy_from_slice(&v.to_ne_bytes());
                    }
                    3 => {
                        let i = self.below(len + 1);
                        let b = self.next() as u8;
                        buf.insert(i, b);
                    }
                    4 if len > 0 => {
                        let i = self.below(len);
                        buf.remove(i);
                    }
                    5 => buf.truncate(self.below(len + 1)),
                    _ => {
                        let more = self.below(16);
                        let b = self.bytes(more);
                        buf.extend_from_slice(&b);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_modes() {
        assert_eq!(posix_mode(0o755), S_IFREG | 0o755);
        assert_eq!(posix_mode((1 << 31) | 0o755), S_IFDIR | 0o755);
        assert_eq!(posix_mode((1 << 23) | 0o755), S_IFREG | 0o4755);
        assert_eq!(posix_mode((1 << 22) | 0o755), S_IFREG | 0o2755);
        assert_eq!(posix_mode((1 << 27) | 0o777), S_IFLNK | 0o777);
        assert_eq!(posix_mode((1 << 26) | (1 << 21)), S_IFCHR);
        assert!(is_dir(posix_mode(1 << 31)));
    }

    fn src(rec: u32, size: u64) -> Source {
        Source {
            rec,
            mode: S_IFREG | 0o644,
            size,
            target: String::new(),
        }
    }

    #[test]
    fn table_roundtrip_and_search() {
        let mut m = BTreeMap::new();
        for (p, r) in [
            ("bin/ls", 0),
            ("bin/python3", 1),
            ("man/man1/awk.1", 2),
            ("man/man1/ls.1", 0),
            ("man/man3/printf.3", 2),
        ] {
            m.entry(p.to_string())
                .or_insert_with(Vec::new)
                .push(src(r, 10));
        }
        m.get_mut("bin/python3").unwrap().push(Source {
            rec: 2,
            mode: S_IFLNK | 0o777,
            size: 9,
            target: "python3.12".into(),
        });
        let (n, raw) = encode(&m);
        assert_eq!(n, 5);
        assert!(
            Table::decode(n, raw.clone(), 2).is_err(),
            "record 2 unknown"
        );
        let t = Table::decode(n, raw, 3).unwrap();
        assert_eq!(t.find("bin/python3"), Some(1));
        assert_eq!(t.find("bin/python"), None);
        let e = t.entries(1);
        assert_eq!(e.len(), 2);
        assert_eq!((e[1].rec, e[1].target), (2, "python3.12"));
        assert_eq!(t.lower_bound("man/"), 2);
        assert_eq!(t.upper_bound("man/man1/awk.1"), 3);
        assert_eq!(t.lower_bound(&past_dir("man/man1/")), 4);
        assert_eq!(t.lower_bound("zzz"), 5);
    }

    #[test]
    fn table_rejects_damage() {
        let mut m = BTreeMap::new();
        m.insert("a".to_string(), vec![src(0, 1)]);
        m.insert("b".to_string(), vec![src(0, 1)]);
        let (n, raw) = encode(&m);
        assert!(Table::decode(n + 1, raw.clone(), 1).is_err());
        assert!(Table::decode(n - 1, raw.clone(), 1).is_err());
        let mut swapped = raw.clone();
        let i = swapped.iter().position(|&b| b == b'b').unwrap();
        swapped[i] = b'a';
        assert!(Table::decode(n, swapped, 1).is_err(), "not increasing");
    }

    #[test]
    fn wire_roundtrip() {
        let req = request(
            LIST_COLLAPSE,
            "man/man1/a",
            "man/man1/awk.1",
            "linux.arm64",
            256,
        )
        .unwrap();
        assert_eq!(req.len(), 256);
        assert_eq!(
            parse_request(&req),
            Some(Req {
                flags: LIST_COLLAPSE,
                query: "man/man1/a",
                after: "man/man1/awk.1",
                platform: "linux.arm64"
            })
        );
        // no `after` nor platform at all (an older client)
        let mut short = vec![0u8; 8];
        short.extend_from_slice(b"bin/ls\0");
        assert_eq!(
            parse_request(&short),
            Some(Req {
                flags: 0,
                query: "bin/ls",
                after: "",
                platform: ""
            })
        );
        // unterminated query
        let mut bad = vec![0u8; 8];
        bad.extend_from_slice(b"bin/ls");
        assert_eq!(parse_request(&bad), None);

        let a = Provided {
            path: "bin/python3".into(),
            package: "dev-lang.python.core.3.12.8.linux.amd64".into(),
            mode: S_IFREG | 0o755,
            size: 14_000,
            symlink: None,
            current: true,
        };
        let b = Provided {
            path: "lib64/libz.so.1".into(),
            package: "sys-libs.zlib.libs.1.3.1.linux.amd64".into(),
            mode: S_IFLNK | 0o777,
            size: 11,
            symlink: Some("libz.so.1.3".into()),
            current: false,
        };
        let mut r = Reply::new(4096);
        assert!(r.push(&a) && r.push(&b));
        let buf = r.finish(true);
        assert_eq!(buf.len() % 8, 0);
        assert_eq!(parse_reply(&buf), Some((vec![a.clone(), b], true)));
        // too small for a second entry
        let mut r = Reply::new(REPLY_HEAD + 80);
        assert!(r.push(&a));
        assert!(!r.push(&a));
        assert_eq!(r.count(), 1);
    }

    #[test]
    fn ioctl_numbers() {
        // _IOWR('a', 1, char[4096]) as <asm-generic/ioctl.h> computes it
        assert_eq!(ioc(IOC_PROVIDES, 4096), 0xd000_6101);
        assert_eq!(ioc(IOC_LIST, MAX_BUF) >> 16 & 0x3fff, MAX_BUF as u32);
    }

    use super::fuzz::Rng;
    use crate::{Arch, ArchOs, Os};
    use std::time::{Duration, Instant};

    /// Fails a randomized test that runs much longer than it should: a
    /// slow path on some input.
    fn within(start: Instant, what: &str) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{what}: too slow ({:?})",
            start.elapsed()
        );
    }

    #[test]
    fn random_requests_parse_or_are_refused() {
        let start = Instant::now();
        let mut rng = Rng::new(1);
        for case in 0..20_000 {
            let flags = rng.next() as u32;
            let strs: Vec<String> = (0..3).map(|_| rng.string(40).replace('\0', "")).collect();
            let need = 8 + strs.iter().map(|s| s.len() + 1).sum::<usize>();
            // too small: refused by the builder
            assert_eq!(
                request(flags, &strs[0], &strs[1], &strs[2], need - 1),
                None,
                "case {case}"
            );
            let size = need + rng.below(64);
            let req = request(flags, &strs[0], &strs[1], &strs[2], size).unwrap();
            assert_eq!(req.len(), size);
            assert_eq!(
                parse_request(&req),
                Some(Req {
                    flags,
                    query: &strs[0],
                    after: &strs[1],
                    platform: &strs[2],
                }),
                "case {case}"
            );
            // damaged, or plain noise: never a panic, and what is parsed
            // comes from the buffer
            let mut bad = req.clone();
            rng.mutate(&mut bad);
            if rng.one_in(4) {
                let n = rng.below(48);
                bad = rng.bytes(n);
            }
            if let Some(r) = parse_request(&bad) {
                assert!(bad.len() >= 9 + r.query.len(), "case {case}");
                for s in [r.query, r.after, r.platform] {
                    assert!(!s.contains('\0'), "case {case}");
                }
            }
        }
        within(start, "requests");
    }

    fn random_provided(rng: &mut Rng) -> Provided {
        // now and then a string too long for the wire's u16 lengths
        let long = |rng: &mut Rng| {
            if rng.one_in(200) {
                "x".repeat(65_530 + rng.below(10))
            } else {
                rng.string(60)
            }
        };
        let path = long(rng);
        let package = long(rng);
        let target = long(rng);
        Provided {
            path,
            package,
            mode: rng.next() as u32,
            size: rng.next(),
            // an empty target is no symlink: it decodes as None
            symlink: (!target.is_empty()).then_some(target),
            current: rng.one_in(2),
        }
    }

    const ARCHS: [Arch; 6] = [
        Arch::Any,
        Arch::X86,
        Arch::Amd64,
        Arch::Arm,
        Arch::Arm64,
        Arch::RiscV64,
    ];
    const OSES: [Os; 4] = [Os::Any, Os::Linux, Os::Darwin, Os::Windows];

    /// Push entries as `serve` does (stop at the first that doesn't fit)
    /// and check the reply: within its cap, aligned, and decoding back to
    /// exactly the entries that fit.
    fn fill<'a, T>(cap: usize, items: &'a [T]) -> (Vec<u8>, usize, bool)
    where
        &'a T: Into<Wire<'a>>,
    {
        let mut r = Reply::new(cap);
        let fit = items.iter().take_while(|e| r.push(*e)).count();
        assert_eq!(r.count() as usize, fit);
        let more = fit < items.len();
        let buf = r.finish(more);
        assert!(buf.len() <= cap, "{} bytes for a cap of {cap}", buf.len());
        assert_eq!(buf.len() % 8, 0);
        (buf, fit, more)
    }

    #[test]
    fn random_replies_fit_their_cap_and_decode_back() {
        let start = Instant::now();
        let mut rng = Rng::new(2);
        for case in 0..3_000 {
            let span = if rng.one_in(2) { 400 } else { MAX_BUF };
            let cap = REPLY_HEAD + rng.below(span);
            let n = rng.below(24);

            let items: Vec<Provided> = (0..n).map(|_| random_provided(&mut rng)).collect();
            let (buf, fit, more) = fill(cap, &items);
            assert_eq!(
                parse_reply(&buf),
                Some((items[..fit].to_vec(), more)),
                "case {case}"
            );

            let pkgs: Vec<PackageInfo> = items
                .iter()
                .map(|p| PackageInfo {
                    name: p.path.clone(),
                    base: p.package.clone(),
                    size: p.size,
                    current: p.current,
                    unsigned: p.mode & 1 != 0,
                })
                .collect();
            let (buf, fit, more) = fill(cap, &pkgs);
            assert_eq!(
                parse_packages(&buf),
                Some((pkgs[..fit].to_vec(), more)),
                "case {case}"
            );

            let dbs: Vec<DatabaseInfo> = items
                .iter()
                .map(|p| DatabaseInfo {
                    name: p.path.clone(),
                    archos: ArchOs::new(*rng.pick(&OSES), *rng.pick(&ARCHS)),
                    version: p.package.clone(),
                    packages: p.size,
                    primary: p.current,
                })
                .collect();
            let (buf, fit, more) = fill(cap, &dbs);
            assert_eq!(
                parse_databases(&buf),
                Some((dbs[..fit].to_vec(), more)),
                "case {case}"
            );

            let status: Vec<(&'static str, String)> = items
                .iter()
                .map(|p| (*rng.pick(&["version", "build", ""]), p.package.clone()))
                .collect();
            let (buf, fit, _) = fill(cap, &status);
            let want: Vec<(String, String)> = status[..fit]
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect();
            assert_eq!(parse_status(&buf), Some(want), "case {case}");
        }
        within(start, "replies");
    }

    #[test]
    fn reply_decoders_survive_damage_and_forged_counts() {
        let start = Instant::now();
        let mut rng = Rng::new(3);
        for case in 0..20_000 {
            let mut buf = if rng.one_in(8) {
                let n = rng.below(256);
                rng.bytes(n)
            } else {
                let n = 1 + rng.below(6);
                let items: Vec<Provided> = (0..n).map(|_| random_provided(&mut rng)).collect();
                fill(MAX_BUF, &items).0
            };
            rng.mutate(&mut buf);
            if rng.one_in(4) && buf.len() >= 4 {
                // the count of a client that trusts it would allocate
                // or loop for this long
                buf[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
            }
            // an entry is 24 bytes at least: no more than that many,
            // whatever the count says
            let most = buf.len() / ENTRY_HEAD;
            if let Some((l, _)) = parse_reply(&buf) {
                assert!(l.len() <= most, "case {case}");
            }
            if let Some((l, _)) = parse_packages(&buf) {
                assert!(l.len() <= most, "case {case}");
            }
            if let Some((l, _)) = parse_databases(&buf) {
                assert!(l.len() <= most, "case {case}");
            }
            if let Some(l) = parse_status(&buf) {
                assert!(l.len() <= most, "case {case}");
            }
        }
        // a forged count over an empty page: refused at once
        let mut buf = vec![0u8; REPLY_HEAD];
        buf[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(parse_reply(&buf), None);
        within(start, "decoders");
    }

    #[test]
    fn damaged_provides_sections_are_refused_or_safe_to_query() {
        let start = Instant::now();
        let mut rng = Rng::new(4);
        for case in 0..3_000 {
            let records = 1 + rng.below(8);
            let mut m: BTreeMap<String, Vec<Source>> = BTreeMap::new();
            for _ in 0..rng.below(12) {
                let path = rng.string(20);
                let srcs = (0..rng.below(3))
                    .map(|_| Source {
                        rec: rng.below(records) as u32,
                        mode: rng.next() as u32,
                        size: rng.next(),
                        target: rng.string(8),
                    })
                    .collect();
                m.insert(path, srcs);
            }
            let (mut count, mut raw) = encode(&m);
            // intact now and then, so that queries on what is accepted run
            if !rng.one_in(4) {
                rng.mutate(&mut raw);
            }
            match rng.below(4) {
                0 => count = u32::MAX,
                1 => count = count.wrapping_add(rng.below(3) as u32).wrapping_sub(1),
                _ => {}
            }
            let Ok(t) = Table::decode(count, raw, records) else {
                continue;
            };
            // accepted: every query answers without panicking
            for i in 0..t.len() {
                let p = t.path(i).to_string();
                assert_eq!(t.find(&p), Some(i), "case {case}");
                for e in t.entries(i) {
                    assert!((e.rec as usize) < records, "case {case}");
                }
            }
            for _ in 0..8 {
                let k = rng.string(20);
                assert!(t.lower_bound(&k) <= t.upper_bound(&k), "case {case}");
                let _ = t.find(&k);
            }
        }
        within(start, "provides sections");
    }

    #[test]
    fn a_forged_path_count_fails_without_reserving_for_it() {
        // a few bytes claiming 4 billion paths (the count is not covered
        // by anything the owner of the data directory cannot rewrite)
        let mut m = BTreeMap::new();
        m.insert("a".to_string(), vec![src(0, 1)]);
        let (_, raw) = encode(&m);
        assert!(Table::decode(u32::MAX, raw, 1).is_err());
    }
}
