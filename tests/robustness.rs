//! A local package cache damaged by whoever owns the data directory is
//! detected and healed, never served.
//!
//! Needs a data directory holding an index and complete cached packages
//! (the repository's files are not in this tree):
//!
//! ```text
//! APKG_TEST_DATA=/path/to/data cargo test --test robustness -- --ignored
//! ```
//!
//! The directory is copied, never modified. Packages are "downloaded"
//! from it by a fetcher (no network): what the damaged copy lacks comes
//! from the intact original, as it would from the repository.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use apkg::{Config, Db, FileKind, Package, Response};

/// Packages of the test data that are complete in its cache.
const PACKAGES: &[&str] = &[
    "sys-libs.zlib.libs.1.4.linux.amd64",
    "app-arch.zstd.libs.1.6.0.linux.amd64",
];

/// xorshift64*: deterministic damage (a seed reproduces a failure).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Serves package files from an intact data directory, as the repository
/// would (ranges included); 404 for anything else (database updates).
struct FromDir {
    root: PathBuf,
    requests: Arc<AtomicUsize>,
}

impl apkg::Fetcher for FromDir {
    fn get(&self, url: &str, range: Option<(u64, u64)>) -> apkg::Result<Response> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        let Some((_, rel)) = url.split_once("/dist/main/") else {
            return Ok(Response::new(404, Vec::new()));
        };
        let file = self.root.join("main").join(rel.replace("%2B", "+"));
        let Ok(data) = std::fs::read(&file) else {
            return Ok(Response::new(404, Vec::new()));
        };
        Ok(match range {
            Some((off, len)) => {
                let end = (off + len).min(data.len() as u64);
                let body = data.get(off as usize..end as usize).unwrap_or_default();
                Response::new(206, body.to_vec())
            }
            None => Response::new(200, data),
        })
    }
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

/// Every regular file of `p`, read: path → content, or the error.
fn contents(p: &Package) -> BTreeMap<String, Result<Vec<u8>, String>> {
    fn walk(p: &Package, dir: &str, out: &mut BTreeMap<String, Result<Vec<u8>, String>>) {
        let entries = match p.read_dir(dir) {
            Ok(e) => e,
            Err(e) => {
                out.insert(format!("{dir}/"), Err(e.to_string()));
                return;
            }
        };
        for e in entries {
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            match e.kind {
                FileKind::Dir => walk(p, &path, out),
                FileKind::File => {
                    out.insert(path.clone(), p.read_file(&path).map_err(|e| e.to_string()));
                }
                _ => {}
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(p, "/", &mut out);
    out
}

fn open(dir: &Path, root: &Path, offline: bool) -> (Db, Arc<AtomicUsize>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let mut cfg = Config::new("main", dir).with_fetcher(FromDir {
        root: root.to_path_buf(),
        requests: requests.clone(),
    });
    cfg.offline = offline;
    (Db::open(cfg).unwrap(), requests)
}

/// Ways the local copy of a package file is damaged.
fn damage(file: &Path, how: u64, rng: &mut Rng) -> String {
    let mut data = std::fs::read(file).unwrap();
    let len = data.len() as u64;
    let what = match how {
        0 => {
            // a few random runs of random bytes anywhere
            for _ in 0..1 + rng.below(8) {
                let at = rng.below(len);
                let n = 1 + rng.below(4096).min(len - at - 1);
                for b in &mut data[at as usize..(at + n) as usize] {
                    *b = rng.next() as u8;
                }
            }
            "random runs"
        }
        1 => {
            // the start: header, signature and hash table
            let n = 1 + rng.below(len.min(64 << 10));
            let at = rng.below(n);
            data[at as usize] ^= 1 << rng.below(8);
            "a bit of the start"
        }
        2 => {
            data.truncate(rng.below(len) as usize);
            "truncated"
        }
        3 => {
            for b in &mut data {
                *b = rng.next() as u8;
            }
            "all random"
        }
        4 => {
            data.clear();
            "emptied"
        }
        5 => {
            data.extend((0..1 + rng.below(100_000)).map(|_| rng.next() as u8));
            "extended"
        }
        _ => {
            std::fs::remove_file(file).unwrap();
            return "removed".into();
        }
    };
    std::fs::write(file, &data).unwrap();
    what.into()
}

#[test]
#[ignore = "needs APKG_TEST_DATA: a data directory with complete cached packages"]
fn damaged_package_cache_is_detected_and_healed() {
    let Some(root) = std::env::var_os("APKG_TEST_DATA").map(PathBuf::from) else {
        panic!("set APKG_TEST_DATA to a data directory (see the top of this file)");
    };
    let dir = std::env::temp_dir().join(format!("apkg-robust-cache-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    copy_dir(&root, &dir);

    // what the intact cache serves, without asking for anything
    let mut want = BTreeMap::new();
    let mut files = BTreeMap::new();
    {
        let (db, requests) = open(&dir, &root, true);
        for name in PACKAGES {
            let p = db.find(name).unwrap();
            let c = contents(&p);
            assert!(c.len() > 3, "{name}: {} files", c.len());
            assert!(c.values().all(Result::is_ok), "{name}: incomplete cache");
            files.insert(*name, p.local_path().to_path_buf());
            want.insert(*name, c);
        }
        assert_eq!(requests.load(Ordering::Relaxed), 0);
    }

    let mut rng = Rng::new(17);
    for case in 0..28 {
        let name = PACKAGES[case % PACKAGES.len()];
        let file = &files[name];
        let what = damage(file, (case / PACKAGES.len()) as u64 % 7, &mut rng);

        // offline: what is read is what was saved, or an error
        {
            let (db, _) = open(&dir, &root, true);
            if let Ok(p) = db.find(name) {
                for (path, got) in contents(&p) {
                    if let Ok(got) = got {
                        let w = want[name].get(&path);
                        assert_eq!(
                            w.map(|w| w.as_ref().unwrap()),
                            Some(&got),
                            "case {case} ({what}): {name}{path} served damaged"
                        );
                    }
                }
            }
        }
        // online: everything reads as before, fetched again as needed
        {
            let (db, _) = open(&dir, &root, false);
            let p = db.find(name).unwrap();
            assert_eq!(
                contents(&p),
                want[name],
                "case {case} ({what}): {name} not healed"
            );
        }
        // healed on disk: offline again, nothing missing
        {
            let (db, requests) = open(&dir, &root, true);
            let p = db.find(name).unwrap();
            assert_eq!(
                contents(&p),
                want[name],
                "case {case} ({what}): {name} not kept"
            );
            assert_eq!(requests.load(Ordering::Relaxed), 0);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}
