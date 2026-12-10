//! Library-level benchmark of reads, lookups and listings inside packages.
//!
//! ```text
//! cargo run --release --example bench -- <cache dir> [package...]
//! ```
//!
//! Each package is downloaded in full first (not timed). Every timed
//! section then runs on a freshly opened [`Db`] (offline), so it starts
//! with cold in-memory caches; sections marked "warm" repeat the same work
//! on the same `Db`.

use std::sync::Arc;
use std::time::Instant;

use apkg::{Config, Db, FileKind, Package};

const DEFAULT_PACKAGES: &[&str] = &["sys-libs.glibc.libs", "dev-lang.python.mod"];

struct Tree {
    /// (path, size) of every regular file
    files: Vec<(String, u64)>,
    /// (path, entry count) of every directory
    dirs: Vec<(String, usize)>,
}

fn join(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

/// Read the whole tree: every directory listed, every entry stat'ed.
fn walk(p: &Package, dir: &str, t: &mut Tree) -> apkg::Result<usize> {
    let list = p.read_dir(dir)?;
    t.dirs.push((dir.to_string(), list.len()));
    let mut n = list.len();
    for e in list {
        let path = join(dir, &e.name);
        let a = p.stat(&path)?;
        match e.kind {
            FileKind::Dir => n += walk(p, &path, t)?,
            FileKind::File => t.files.push((path, a.size)),
            _ => {}
        }
    }
    Ok(n)
}

fn read_all(p: &Package, path: &str, chunk: usize) -> apkg::Result<u64> {
    let mut buf = vec![0u8; chunk];
    let mut off = 0u64;
    loop {
        let n = p.read_at(path, off, &mut buf)?;
        if n == 0 {
            return Ok(off);
        }
        off += n as u64;
    }
}

fn fresh(dir: &str, name: &str) -> Arc<Package> {
    let mut cfg = Config::new("main", dir);
    cfg.offline = true;
    let db = Db::open(cfg).expect("open db");
    db.find(name).expect("find package")
}

fn mbs(bytes: u64, secs: f64) -> f64 {
    bytes as f64 / secs / (1 << 20) as f64
}

fn bench(dir: &str, name: &str) -> apkg::Result<()> {
    // download everything, then find out the shape of the package
    let db = Db::open(Config::new("main", dir))?;
    let p = db.find(name)?;
    p.fetch_all()?;
    let mut tree = Tree {
        files: Vec::new(),
        dirs: Vec::new(),
    };
    walk(&p, "/", &mut tree)?;
    tree.files.sort_by_key(|a| std::cmp::Reverse(a.1));
    tree.dirs.sort_by_key(|a| std::cmp::Reverse(a.1));
    println!(
        "== {} ({} bytes, {} files, {} dirs, biggest dir {} with {} entries)",
        p.name(),
        p.size(),
        tree.files.len(),
        tree.dirs.len(),
        tree.dirs[0].0,
        tree.dirs[0].1
    );
    drop(p);
    drop(db);

    // sequential 128 KiB reads of the largest files
    let big: Vec<&(String, u64)> = tree.files.iter().take(4).collect();
    for warm in [false, true] {
        let p = fresh(dir, name);
        let runs = if warm { 2 } else { 1 };
        let mut total = 0;
        let mut t = 0.0;
        for r in 0..runs {
            let start = Instant::now();
            let mut bytes = 0;
            for (path, _) in &big {
                bytes += read_all(&p, path, 128 << 10)?;
            }
            if r == runs - 1 {
                t = start.elapsed().as_secs_f64();
                total = bytes;
            }
        }
        println!(
            "seq 128K reads, {} largest files ({}): {:.1} MiB/s ({total} bytes in {:.3}s)",
            big.len(),
            if warm { "warm" } else { "cold" },
            mbs(total, t),
            t
        );
    }

    // unaligned sequential reads (like a reader with a 4 KiB header skip)
    {
        let p = fresh(dir, name);
        let (path, size) = big[0];
        let mut buf = vec![0u8; 128 << 10];
        let start = Instant::now();
        let mut off = 4096u64;
        while off < *size {
            let n = p.read_at(path, off, &mut buf)?;
            if n == 0 {
                break;
            }
            off += n as u64;
        }
        let t = start.elapsed().as_secs_f64();
        println!(
            "seq 128K reads at 4K offset, largest file: {:.1} MiB/s",
            mbs(off - 4096, t)
        );
    }

    // random 4 KiB reads in the largest file
    {
        let p = fresh(dir, name);
        let (path, size) = big[0];
        let mut buf = vec![0u8; 4096];
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let n = 4000;
        let start = Instant::now();
        for _ in 0..n {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let off = x % size.saturating_sub(4096).max(1);
            p.read_at(path, off, &mut buf)?;
        }
        let t = start.elapsed().as_secs_f64();
        println!(
            "random 4K reads in {path}: {n} in {:.3}s ({:.1} us/read)",
            t,
            t * 1e6 / n as f64
        );
    }

    // small files (most live in fragments): whole-file reads
    {
        let small: Vec<&(String, u64)> = tree.files.iter().filter(|f| f.1 < 64 << 10).collect();
        let p = fresh(dir, name);
        let start = Instant::now();
        let mut bytes = 0;
        for (path, _) in &small {
            bytes += read_all(&p, path, 4096)?;
        }
        let t = start.elapsed().as_secs_f64();
        println!(
            "small files (<64K) in 4K reads: {} files, {bytes} bytes in {:.3}s ({:.1} us/file)",
            small.len(),
            t,
            t * 1e6 / small.len().max(1) as f64
        );
    }

    // lookup of every entry of the biggest directory
    {
        let (d, _) = &tree.dirs[0];
        let p = fresh(dir, name);
        let names: Vec<String> = p.read_dir(d)?.into_iter().map(|e| e.name).collect();
        for warm in [false, true] {
            let start = Instant::now();
            for n in &names {
                p.stat(&join(d, n))?;
            }
            let t = start.elapsed().as_secs_f64();
            println!(
                "stat every entry of {d} ({}): {} in {:.3}s ({:.1} us/entry)",
                if warm { "warm" } else { "cold" },
                names.len(),
                t,
                t * 1e6 / names.len() as f64
            );
        }
    }

    // readdir + stat of the whole tree
    {
        let p = fresh(dir, name);
        for warm in [false, true] {
            let mut t2 = Tree {
                files: Vec::new(),
                dirs: Vec::new(),
            };
            let start = Instant::now();
            let n = walk(&p, "/", &mut t2)?;
            let t = start.elapsed().as_secs_f64();
            println!(
                "readdir+stat whole tree ({}): {n} entries in {:.3}s ({:.1} us/entry)",
                if warm { "warm" } else { "cold" },
                t,
                t * 1e6 / n as f64
            );
        }
    }

    // N threads reading different files of the same package
    let set: Vec<String> = tree.files.iter().take(32).map(|(p, _)| p.clone()).collect();
    for threads in [1usize, 4, 8] {
        let p = fresh(dir, name);
        let start = Instant::now();
        let bytes: u64 = std::thread::scope(|s| {
            let hs: Vec<_> = (0..threads)
                .map(|i| {
                    let p = &p;
                    let set = &set;
                    s.spawn(move || {
                        let mut b = 0;
                        for f in set.iter().skip(i).step_by(threads) {
                            b += read_all(p, f, 128 << 10).expect("read");
                        }
                        b
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        });
        let t = start.elapsed().as_secs_f64();
        println!(
            "{threads} thread(s), {} largest files, 128K reads: {:.1} MiB/s ({:.3}s)",
            set.len(),
            mbs(bytes, t),
            t
        );
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: {} <cache dir> [package...]", args[0]);
        std::process::exit(2);
    }
    let names: Vec<&str> = if args.len() > 2 {
        args[2..].iter().map(String::as_str).collect()
    } else {
        DEFAULT_PACKAGES.to_vec()
    };
    for n in names {
        if let Err(e) = bench(&args[1], n) {
            eprintln!("{n}: {e}");
            std::process::exit(1);
        }
    }
}
