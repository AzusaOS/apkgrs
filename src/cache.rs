//! Local package cache maintenance.
//!
//! Package images are cached as sparse `.apkg` files under
//! `<path>/<db name>/`, mirroring the repository layout. Nothing is evicted
//! automatically; [`crate::Db::clean_cache`] removes files that were not
//! used for a while, and [`trim`] bounds the cache's size: since any local
//! user can read every package, which together weigh hundreds of GB, age
//! alone does not keep the cache from filling the disk.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::package::{Evict, Package};

// `Limits`, `trim` and `downloaded_total` are for `Db` to call (a size
// bound in its configuration, checked hourly and as downloads add data).

/// Outcome of [`crate::Db::clean_cache`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CacheCleanup {
    /// Package files removed.
    pub removed: usize,
    /// Disk space released, in bytes (allocated blocks, not apparent size).
    pub freed: u64,
    /// Package files kept because they were used recently.
    pub kept: usize,
    /// Disk space still used by the kept files, in bytes.
    pub kept_bytes: u64,
}

/// Space allocated on disk for a (sparse) file.
pub(crate) fn disk_usage(m: &fs::Metadata) -> u64 {
    #[cfg(any(unix, target_os = "fullrust"))]
    {
        use std::os::unix::fs::MetadataExt;
        m.blocks() * 512
    }
    #[cfg(not(any(unix, target_os = "fullrust")))]
    {
        m.len()
    }
}

/// Every `.apkg` file below `dir`.
pub(crate) fn package_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for e in rd {
        let e = e?;
        let t = e.file_type()?;
        if t.is_dir() {
            package_files(&e.path(), out)?;
        } else if t.is_file() && e.file_name().to_string_lossy().ends_with(".apkg") {
            out.push(e.path());
        }
    }
    Ok(())
}

/// Remove `path` if it is a file not modified since `cutoff`. Returns the
/// space freed, or `None` if it was kept (with its size).
pub(crate) fn remove_if_older(path: &Path, cutoff: SystemTime) -> io::Result<Result<u64, u64>> {
    let m = fs::symlink_metadata(path)?;
    if m.modified()? >= cutoff {
        return Ok(Err(disk_usage(&m)));
    }
    fs::remove_file(path)?;
    Ok(Ok(disk_usage(&m)))
}

/// Remove empty directories below `dir` (not `dir` itself).
pub(crate) fn prune_empty_dirs(dir: &Path) -> io::Result<bool> {
    let mut empty = true;
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for e in rd {
        let e = e?;
        if e.file_type()?.is_dir() {
            let p = e.path();
            if prune_empty_dirs(&p)? && fs::remove_dir(&p).is_ok() {
                continue;
            }
        }
        empty = false;
    }
    Ok(empty)
}

/// Bounds on the size of the package cache (see [`trim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Limits {
    /// Most disk space the cached package files may take, in bytes
    /// (allocated blocks); 0: no bound.
    pub max_bytes: u64,
    /// Least free space to leave on the filesystem holding the cache, in
    /// percent of its size; 0: none. Only enforced where free space can
    /// be measured (builds with the `fuse` or `tools` feature).
    pub min_free_percent: u8,
    /// Cap on what `min_free_percent` asks for, in bytes; 0: none. With
    /// 10% and 2 GiB, a 7 TB filesystem keeps 2 GiB free, a 10 GB one 1 GB.
    pub min_free_max: u64,
    /// Packages used more recently than this are never evicted: what is
    /// being read right now stays, and the cache can't thrash. The bound
    /// may be exceeded by that much recent use.
    pub min_idle: Duration,
}

/// Default for [`Limits::min_idle`].
pub(crate) const MIN_IDLE: Duration = Duration::from_secs(60);

impl Limits {
    pub(crate) fn new(max_bytes: u64, min_free_percent: u8, min_free_max: u64) -> Limits {
        Limits {
            max_bytes,
            min_free_percent: min_free_percent.min(100),
            min_free_max,
            min_idle: MIN_IDLE,
        }
    }

    /// Whether there is anything to enforce.
    pub(crate) fn is_none(&self) -> bool {
        self.max_bytes == 0 && self.min_free_percent == 0
    }
}

/// Bytes of package data this process downloaded so far. The cache grows
/// by at most that: checking it against the last [`trim`] tells when the
/// next one is due.
pub(crate) fn downloaded_total() -> u64 {
    crate::remote::downloaded_total()
}

/// Size and available space of the filesystem holding `path` (or its
/// closest existing parent), when it can be measured.
pub(crate) fn fs_space(path: &Path) -> Option<(u64, u64)> {
    #[cfg(any(feature = "fuse", feature = "tools"))]
    {
        let mut p = path;
        loop {
            match oscall::fs::space(p.as_os_str().as_encoded_bytes()) {
                Ok(s) => return Some((s.total(), s.available())),
                Err(_) => p = p.parent()?,
            }
        }
    }
    #[cfg(not(any(feature = "fuse", feature = "tools")))]
    {
        let _ = path;
        None
    }
}

/// A cached package file.
struct Cached {
    path: PathBuf,
    /// Disk space it takes.
    usage: u64,
    /// When it was last used: by this process if it did, else when the
    /// file was last opened or written.
    used: SystemTime,
    package: Option<Arc<Package>>,
}

/// Bytes to free so that `total` bytes of cache meet `limits`, on a
/// filesystem of `space` (size, available) if known.
fn excess(limits: &Limits, total: u64, space: Option<(u64, u64)>) -> u64 {
    let mut need = 0;
    if limits.max_bytes > 0 {
        need = total.saturating_sub(limits.max_bytes);
    }
    if limits.min_free_percent > 0
        && let Some((size, avail)) = space
    {
        let mut want = (size as u128 * u128::from(limits.min_free_percent) / 100) as u64;
        if limits.min_free_max > 0 {
            want = want.min(limits.min_free_max);
        }
        need = need.max(want.saturating_sub(avail));
    }
    need
}

/// Evict least recently used package files below `root` (the cache of a
/// database) until the cache meets `limits`. `packages` are the database's
/// live package instances (as `instances` returns them).
///
/// A package used within `limits.min_idle` is never evicted, and neither
/// is an unsigned image (not a cache file). A package open in memory is
/// closed before its file is deleted, as [`Db::clean_cache`] does: reads
/// in progress finish through their open handle, and the next access
/// reopens the package and downloads again, every block verified as ever.
/// A file no package instance had is checked again right before it is
/// deleted: a package instantiated meanwhile keeps it. Empty directories left behind are removed.
///
/// Returns what was removed and what is left (`kept`, `kept_bytes`: the
/// whole cache after trimming).
///
/// [`Db::clean_cache`]: crate::Db::clean_cache
pub(crate) fn trim(
    root: &Path,
    instances: &dyn Fn() -> Vec<Arc<Package>>,
    limits: &Limits,
) -> crate::Result<CacheCleanup> {
    let mut out = CacheCleanup::default();
    if limits.is_none() {
        return Ok(out);
    }
    let mut paths = Vec::new();
    package_files(root, &mut paths)?;
    let known: HashMap<PathBuf, Arc<Package>> = instances()
        .into_iter()
        .map(|p| (p.local_path().to_path_buf(), p))
        .collect();
    let mut files = Vec::with_capacity(paths.len());
    let mut total = 0u64;
    for path in paths {
        let m = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        let package = known.get(&path).cloned();
        if package.as_ref().is_some_and(|p| p.is_unsigned()) {
            continue;
        }
        let mtime = m.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let used = package
            .as_ref()
            .and_then(|p| p.last_used())
            .map_or(mtime, |t| t.max(mtime));
        let usage = disk_usage(&m);
        total += usage;
        files.push(Cached {
            path,
            usage,
            used,
            package,
        });
    }
    out.kept = files.len();
    out.kept_bytes = total;
    let need = excess(limits, total, fs_space(root));
    if need == 0 {
        return Ok(out);
    }

    let cutoff = SystemTime::now()
        .checked_sub(limits.min_idle)
        .unwrap_or(SystemTime::UNIX_EPOCH);
    files.sort_by_key(|f| f.used);
    for f in &files {
        if out.freed >= need || f.used >= cutoff {
            break;
        }
        let freed = match &f.package {
            // closes it first; keeps it if it was used meanwhile
            Some(p) => match p.evict_if_idle(cutoff)? {
                Evict::Removed(n) => Some(n),
                Evict::Kept | Evict::Absent => None,
            },
            None => {
                if instances().iter().any(|p| p.local_path() == f.path) {
                    // instantiated meanwhile: left for the next round
                    None
                } else {
                    match remove_if_older(&f.path, cutoff) {
                        Ok(Ok(n)) => Some(n),
                        Ok(Err(_)) => None,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        };
        if let Some(n) = freed {
            out.removed += 1;
            out.freed += n;
            out.kept -= 1;
            out.kept_bytes = out.kept_bytes.saturating_sub(f.usage);
        }
    }
    if out.removed > 0 {
        prune_empty_dirs(root)?;
        crate::log!(
            "apkgdb: cache over its bound: evicted {} packages ({} KiB), {} left ({} KiB)",
            out.removed,
            out.freed >> 10,
            out.kept,
            out.kept_bytes >> 10
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Net;

    struct Root(PathBuf);
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// A 64 KiB file at `path` last modified `age` ago; its disk usage.
    fn file(path: &Path, age: Duration) -> u64 {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![1u8; 64 << 10]).unwrap();
        let f = fs::File::options().write(true).open(path).unwrap();
        f.set_modified(SystemTime::now() - age).unwrap();
        disk_usage(&fs::metadata(path).unwrap())
    }

    fn package(name: &str, local: &Path) -> Arc<Package> {
        Arc::new(Package::new(
            name.into(),
            [name.len() as u8; 32],
            1 << 20,
            10,
            name.into(),
            format!("mem://{name}"),
            Arc::new(Net::new(None, true)),
            local.to_path_buf(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            crate::osarch::ArchOs::parse("linux.amd64").unwrap(),
        ))
    }

    #[test]
    fn trim_evicts_least_recently_used_first() {
        let root = Root(std::env::temp_dir().join(format!("apkg-trim-{}", std::process::id())));
        let r = &root.0;
        let day = Duration::from_secs(86400);
        let a = r.join("x/a.apkg");
        let b = r.join("y/b.apkg");
        let c = r.join("y/c.apkg");
        let d = r.join("d.apkg");
        let other = r.join("x/notes.txt");
        let ua = file(&a, 3 * day);
        let ub = file(&b, 2 * day);
        let uc = file(&c, 5 * day);
        let ud = file(&d, day);
        file(&other, 9 * day);
        let total = ua + ub + uc + ud;
        let pb = package("b", &b);
        let pc = package("c", &c);
        // c is old on disk but in use: its open attempt (failing, there is
        // no valid package there) counts as use
        assert!(pc.stat("/").is_err());
        let live = vec![pb.clone(), pc.clone()];
        let packages = || live.clone();

        // within bounds: nothing to do
        let out = trim(r, &packages, &Limits::new(total, 0, 0)).unwrap();
        assert_eq!((out.removed, out.kept, out.kept_bytes), (0, 4, total));
        assert!(trim(r, &packages, &Limits::new(0, 0, 0)).unwrap().kept == 0);

        // one file over: the oldest (a, never opened) goes
        let out = trim(r, &packages, &Limits::new(total - 1, 0, 0)).unwrap();
        assert_eq!((out.removed, out.freed), (1, ua));
        assert!(!a.exists() && b.exists() && c.exists() && d.exists());
        assert!(!r.join("x").join("a.apkg").exists() && other.exists());

        // down to one byte: everything but the package in use
        let out = trim(r, &packages, &Limits::new(1, 0, 0)).unwrap();
        assert_eq!((out.removed, out.freed), (2, ub + ud));
        assert_eq!((out.kept, out.kept_bytes), (1, uc));
        assert!(!b.exists() && c.exists() && !d.exists());
        // the emptied directory is gone, the one with another file stays
        assert!(!r.join("y").join("b.apkg").exists() && r.join("x").exists());

        // and once it is idle long enough, it goes too
        let mut l = Limits::new(1, 0, 0);
        l.min_idle = Duration::ZERO;
        std::thread::sleep(Duration::from_millis(1100));
        let out = trim(r, &packages, &l).unwrap();
        assert_eq!((out.removed, out.kept), (1, 0));
        assert!(!c.exists() && !r.join("y").exists());
    }

    #[test]
    fn unsigned_images_are_never_evicted() {
        let root = Root(std::env::temp_dir().join(format!("apkg-trim-u-{}", std::process::id())));
        let img = root.0.join("u/img.apkg");
        file(&img, Duration::from_secs(86400 * 30));
        let p = Package::new_unsigned(
            "u".into(),
            [7; 32],
            img.clone(),
            64 << 10,
            10,
            crate::osarch::ArchOs::parse("linux.amd64").unwrap(),
            Arc::new(Net::new(None, true)),
        );
        let p = Arc::new(p);
        let packages = || vec![p.clone()];
        let out = trim(&root.0, &packages, &Limits::new(1, 0, 0)).unwrap();
        assert_eq!(out.removed, 0);
        assert!(img.exists());
    }

    #[test]
    fn excess_takes_the_stricter_bound() {
        let l = |max, pct| Limits::new(max, pct, 0);
        assert_eq!(excess(&l(0, 0), 500, Some((1000, 0))), 0);
        assert_eq!(excess(&l(400, 0), 500, None), 100);
        // 10% of 1000 must stay free, 30 are: 70 to free
        assert_eq!(excess(&l(0, 10), 500, Some((1000, 30))), 70);
        assert_eq!(excess(&l(450, 10), 500, Some((1000, 30))), 70);
        assert_eq!(excess(&l(300, 10), 500, Some((1000, 30))), 200);
        // free space unknown: only the size bound applies
        assert_eq!(excess(&l(0, 10), 500, None), 0);
        assert_eq!(excess(&l(0, 200), 0, Some((1000, 0))), 1000);
        // 10% of 1000 capped at 50: 50 must stay free, 30 are
        assert_eq!(excess(&Limits::new(0, 10, 50), 500, Some((1000, 30))), 20);
        assert_eq!(excess(&Limits::new(0, 10, 50), 500, Some((1000, 60))), 0);
    }
}
