//! Tests against the live repository; run with `cargo test -- --ignored`.

use std::time::Duration;

use apkg::{Config, Db};

#[test]
#[ignore = "needs the live repository"]
fn idle_packages_unload_and_reopen() {
    let dir = std::env::temp_dir().join(format!("apkg-live-unload-{}", std::process::id()));
    let db = Db::open(Config::new("main", &dir)).unwrap();
    let p = db.find("sys-libs.zlib.libs").unwrap();
    let ino = p.start_ino();
    let first = p.read_file("/.ld.so.conf").unwrap();
    assert!(p.is_open());
    // used just now: kept
    assert_eq!(db.unload_idle(Duration::from_secs(600)), 0);
    assert!(p.is_open());
    // idle for any time at all: unloaded, file kept
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(db.unload_idle(Duration::ZERO), 1);
    assert!(!p.is_open());
    assert!(p.local_path().exists());
    let mtime = || {
        std::fs::metadata(p.local_path())
            .unwrap()
            .modified()
            .unwrap()
    };
    let before = mtime();
    // reopened transparently, same data and inode numbers
    assert_eq!(p.read_file("/.ld.so.conf").unwrap(), first);
    assert!(p.is_open());
    assert_eq!(p.start_ino(), ino);
    // all was cached: reopening wrote nothing
    assert_eq!(mtime(), before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "needs the live repository"]
fn background_fill_completes_recent_packages() {
    let dir = std::env::temp_dir().join(format!("apkg-live-fill-{}", std::process::id()));
    let db = Db::open(Config::new("main", &dir)).unwrap();
    // big enough that one read (with its read-ahead) leaves most missing
    let p = db.find("dev-lang.python.libs").unwrap();
    assert!(p.size() > 8 << 20, "{} bytes", p.size());
    p.read_file("/.ld.so.conf").unwrap();
    let mut downloaded = 0;
    let mut steps = 0;
    while let Some(n) = db.fill_step(1 << 20).unwrap() {
        downloaded += n;
        steps += 1;
        assert!(steps < 10_000, "fill does not converge");
    }
    assert!(downloaded > 0, "nothing was missing?");
    assert!(steps > 1, "steps are bounded by max_bytes");
    // complete: every file reads without the network
    db.set_offline(true);
    fn walk(p: &apkg::Package, dir: &str, files: &mut usize) {
        for e in p.read_dir(dir).unwrap() {
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            match e.kind {
                apkg::FileKind::Dir => walk(p, &path, files),
                apkg::FileKind::File => {
                    p.read_file(&path).unwrap();
                    *files += 1;
                }
                _ => {}
            }
        }
    }
    let mut files = 0;
    walk(&p, "/", &mut files);
    assert!(files > 3);
    // nothing left to do, and unloaded packages are not filled
    assert_eq!(db.fill_step(1 << 20).unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Serves the live repository through `curl`, flipping one byte of every
/// answer that covers `corrupt_at` in the package file, and counting how
/// often that byte is downloaded.
struct CorruptingFetcher {
    corrupt_at: u64,
    hits: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    package: String,
}

impl apkg::Fetcher for CorruptingFetcher {
    fn get(&self, url: &str, range: Option<(u64, u64)>) -> apkg::Result<apkg::Response> {
        use std::sync::atomic::Ordering;
        let out = std::env::temp_dir().join(format!(
            "apkg-live-curl-{}-{}",
            std::process::id(),
            self.requests.fetch_add(1, Ordering::Relaxed)
        ));
        let mut cmd = std::process::Command::new("curl");
        cmd.args(["-s", "-L", "-o"])
            .arg(&out)
            .args(["-w", "%{http_code}"]);
        if let Some((off, len)) = range {
            cmd.args(["-H", &format!("Range: bytes={}-{}", off, off + len - 1)]);
        }
        let o = cmd
            .arg(url)
            .output()
            .map_err(|e| apkg::Error::unreachable(url, e))?;
        let status: u16 = String::from_utf8_lossy(&o.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        let mut body = std::fs::read(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        if let Some((off, _)) = range
            && url.contains(&self.package)
            && self.corrupt_at >= off
            && self.corrupt_at < off + body.len() as u64
        {
            body[(self.corrupt_at - off) as usize] ^= 0xff;
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        Ok(apkg::Response::new(status, body))
    }
}

#[test]
#[ignore = "needs the live repository and curl"]
fn corrupt_block_on_the_bucket_is_not_downloaded_in_a_loop() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = std::env::temp_dir().join(format!("apkg-live-corrupt-{}", std::process::id()));
    // find the package's size and path with a plain database first
    let plain = Db::open(Config::new("main", &dir)).unwrap();
    let p = plain.find("dev-lang.python.libs").unwrap();
    let (size, rel) = (p.size(), p.repo_path().to_string());
    let name = p.name().to_string();
    drop((p, plain));
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let db = Db::open(Config::new("main", &dir).with_fetcher(CorruptingFetcher {
        corrupt_at: size / 2,
        hits: hits.clone(),
        requests: requests.clone(),
        package: rel.rsplit('/').next().unwrap().to_string(),
    }))
    .unwrap();
    let p = db.find(&name).unwrap();
    p.read_file("/.ld.so.conf").unwrap();
    // background filling ends, having met the corrupt block once
    let mut steps = 0;
    while db.fill_step(1 << 20).unwrap().is_some() {
        steps += 1;
        assert!(steps < 10_000, "fill does not converge");
    }
    assert_eq!(
        hits.load(Ordering::Relaxed),
        1,
        "corrupt block downloaded more than once"
    );
    let before = requests.load(Ordering::Relaxed);
    assert_eq!(db.fill_step(1 << 20).unwrap(), None);
    // every file reads, except the one over the corrupt block, which fails
    // at once on every attempt without downloading again
    fn walk(p: &apkg::Package, dir: &str, ok: &mut usize, bad: &mut Vec<String>) {
        for e in p.read_dir(dir).unwrap() {
            let path = format!("{}/{}", dir.trim_end_matches('/'), e.name);
            match e.kind {
                apkg::FileKind::Dir => walk(p, &path, ok, bad),
                apkg::FileKind::File => match p.read_file(&path) {
                    Ok(_) => *ok += 1,
                    // (fstool's file reader turns the error into text, so it
                    // may come back as an i/o error carrying the message)
                    Err(e) if e.to_string().contains("failed verification") => bad.push(path),
                    Err(e) => panic!("{path}: {e}"),
                },
                _ => {}
            }
        }
    }
    let (mut ok, mut bad) = (0, Vec::new());
    walk(&p, "/", &mut ok, &mut bad);
    assert!(ok > 10, "{ok} files read");
    assert!(!bad.is_empty(), "the corrupt block was used by no file?");
    for path in &bad {
        let e = p.read_file(path).unwrap_err();
        assert!(e.to_string().contains("failed verification"), "{e}");
    }
    assert_eq!(
        requests.load(Ordering::Relaxed),
        before,
        "a read downloaded again"
    );
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    let _ = std::fs::remove_dir_all(&dir);
}
