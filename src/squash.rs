//! Read access to squashfs images: what `apkg-convert` puts in a
//! package's metadata, and what an unsigned image (see
//! [`Config::unsigned`](crate::Config::unsigned)) provides.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

use fstool::block::FileBackend;
use fstool::fs::squashfs::Squashfs;

use crate::error::{Error, Result};
use crate::package::FileKind;

/// Go's `fs.FileMode` encoding of a mode (type bits are Go's own).
fn go_file_mode(kind: FileKind, perm: u16) -> u32 {
    let mut m = u32::from(perm & 0o777);
    if perm & 0o4000 != 0 {
        m |= 1 << 23;
    }
    if perm & 0o2000 != 0 {
        m |= 1 << 22;
    }
    if perm & 0o1000 != 0 {
        m |= 1 << 20;
    }
    m | match kind {
        FileKind::Dir => 1 << 31,
        FileKind::Symlink => 1 << 27,
        FileKind::BlockDevice => 1 << 26,
        FileKind::CharDevice => (1 << 26) | (1 << 21),
        FileKind::Fifo => 1 << 25,
        FileKind::Socket => 1 << 24,
        FileKind::File => 0,
    }
}

fn kind_of(k: fstool::fs::EntryKind) -> FileKind {
    use fstool::fs::EntryKind as E;
    match k {
        E::Dir => FileKind::Dir,
        E::Symlink => FileKind::Symlink,
        E::Char => FileKind::CharDevice,
        E::Block => FileKind::BlockDevice,
        E::Fifo => FileKind::Fifo,
        E::Socket => FileKind::Socket,
        _ => FileKind::File,
    }
}

/// Match one path segment against a glob segment (`*` and `?`).
fn seg_match(pat: &[u8], s: &[u8]) -> bool {
    match pat.split_first() {
        None => s.is_empty(),
        Some((b'*', rest)) => (0..=s.len()).any(|i| seg_match(rest, &s[i..])),
        Some((b'?', rest)) => !s.is_empty() && seg_match(rest, &s[1..]),
        Some((c, rest)) => s.first() == Some(c) && seg_match(rest, &s[1..]),
    }
}

/// One path a package provides (see [`Image::provides`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ProvidedPath {
    /// Anything but a symlink: its Go `fs.FileMode` and size.
    File { mode: u32, size: u64 },
    /// A symlink, with its target (never containing a `/`).
    Symlink(String),
}

/// The paths a package of `subcat` for `arch` lists in its `provides`.
fn provide_globs(subcat: &str, arch: &str) -> &'static [&'static str] {
    match subcat {
        "core" => &["bin/*", "sbin/*", "udev/*"],
        "libs" if arch == "amd64" => &["lib32/*", "lib64/*"],
        "libs" => &["lib/*"],
        "dev" => &["pkgconfig/*.pc", "cmake/*", "bin/*", "sbin/*"],
        "mod" => &[
            "pkgconfig/*.pc",
            "cmake/*",
            "bin/*",
            "sbin/*",
            "lib/python*/site-packages/*",
        ],
        "doc" => &["man/man*/*", "man/*/man*/*", "info/*"],
        _ => &[],
    }
}

/// Read access to a squashfs image (being converted, or served unsigned).
pub(crate) struct Image {
    pub(crate) sq: Squashfs,
    pub(crate) dev: FileBackend,
}

impl Image {
    pub(crate) fn open(path: &Path) -> Result<Image> {
        let mut dev = FileBackend::open_read_only(path).map_err(Error::fs)?;
        let sq = Squashfs::open(&mut dev).map_err(Error::fs)?;
        Ok(Image { sq, dev })
    }

    /// The paths this image provides, as a package of `subcat` for `arch`, as its metadata
    /// lists them: files and symlinks matching the globs of its
    /// subcategory. Symlinks whose target has a `/` are left out.
    pub(crate) fn provides(&mut self, subcat: &str, arch: &str) -> BTreeMap<String, ProvidedPath> {
        let mut out = BTreeMap::new();
        for g in provide_globs(subcat, arch) {
            for m in self.glob(g) {
                if out.contains_key(&m) {
                    continue;
                }
                let Ok(meta) = self.sq.inode_meta(&mut self.dev, &format!("/{m}")) else {
                    continue;
                };
                let kind = kind_of(meta.kind);
                if kind == FileKind::Symlink {
                    if let Ok(t) = self.sq.read_symlink(&mut self.dev, &format!("/{m}"))
                        && !t.contains('/')
                    {
                        out.insert(m, ProvidedPath::Symlink(t));
                    }
                } else {
                    let mode = go_file_mode(kind, meta.mode);
                    out.insert(
                        m,
                        ProvidedPath::File {
                            mode,
                            size: meta.file_size,
                        },
                    );
                }
            }
        }
        out
    }

    pub(crate) fn list(&mut self, dir: &str) -> Vec<(String, FileKind)> {
        self.sq
            .list_path(&mut self.dev, dir)
            .map(|l| l.into_iter().map(|e| (e.name, kind_of(e.kind))).collect())
            .unwrap_or_default()
    }

    /// `fs.Glob` over the image (relative patterns, no escapes).
    fn glob(&mut self, pattern: &str) -> Vec<String> {
        let mut cur = vec![String::new()];
        let segs: Vec<&str> = pattern.split('/').collect();
        for (i, seg) in segs.iter().enumerate() {
            let last = i == segs.len() - 1;
            let mut next = Vec::new();
            for base in &cur {
                let dir = if base.is_empty() {
                    "/".to_string()
                } else {
                    format!("/{base}")
                };
                let mut entries = self.list(&dir);
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, kind) in entries {
                    if !seg_match(seg.as_bytes(), name.as_bytes())
                        || (!last && kind != FileKind::Dir)
                    {
                        continue;
                    }
                    next.push(if base.is_empty() {
                        name
                    } else {
                        format!("{base}/{name}")
                    });
                }
            }
            cur = next;
        }
        cur
    }

    pub(crate) fn read_file(&mut self, path: &str) -> Result<Option<Vec<u8>>> {
        let mut r = match self.sq.open_file_reader(&mut self.dev, path) {
            Ok(r) => r,
            Err(fstool::Error::InvalidArgument(m)) if m.contains("no such entry") => {
                return Ok(None);
            }
            Err(e) => return Err(Error::fs(e)),
        };
        let mut v = Vec::new();
        r.read_to_end(&mut v)?;
        Ok(Some(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globbing() {
        assert!(seg_match(b"*", b"anything"));
        assert!(seg_match(b"*.pc", b"zlib.pc"));
        assert!(!seg_match(b"*.pc", b"zlib.pcx"));
        assert!(seg_match(b"python*", b"python3.12"));
        assert!(seg_match(b"man?", b"man1"));
        assert!(!seg_match(b"man?", b"man"));
    }

    #[test]
    fn go_modes() {
        assert_eq!(go_file_mode(FileKind::File, 0o755), 0o755);
        assert_eq!(go_file_mode(FileKind::Dir, 0o755), (1 << 31) | 0o755);
        assert_eq!(go_file_mode(FileKind::File, 0o4755), (1 << 23) | 0o755);
    }
}
