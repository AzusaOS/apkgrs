//! Library-level benchmark of reads, lookups and listings inside packages.
//!
//! ```text
//! cargo run --release --example bench -- <cache dir> [package...]
//! ```
//!
//! ```text
//! cargo run --release --example bench -- --many <N> <cache dir> [budget MiB]
//! ```
//!
//! reads files in `N` packages spread over the database (downloading what
//! is read) and reports the memory they hold: charged to the budget (see
//! `apkg::membudget`) and resident.
//!
//! Each package is downloaded in full first (not timed). Every timed
//! section then runs on a freshly opened [`Db`] (offline), so it starts
//! with cold in-memory caches; sections marked "warm" repeat the same work
//! on the same `Db`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

    // N threads reading the same package, cold: the work is split in
    // 1 MiB units handed out in order (so a big file doesn't end up on one
    // thread), every unit read in 128 KiB reads
    let set: Vec<(String, u64)> = tree.files.iter().take(32).cloned().collect();
    let units: Vec<(&str, u64)> = set
        .iter()
        .flat_map(|(p, size)| (0..size.div_ceil(1 << 20)).map(move |u| (p.as_str(), u << 20)))
        .collect();
    for threads in [1usize, 4, 8] {
        let p = fresh(dir, name);
        let next = AtomicUsize::new(0);
        let start = Instant::now();
        let bytes: u64 = par(threads, || {
            let mut buf = vec![0u8; 128 << 10];
            let mut b = 0;
            while let Some(&(f, off)) = units.get(next.fetch_add(1, Ordering::Relaxed)) {
                for k in 0..8 {
                    b += p.read_at(f, off + k * (128 << 10), &mut buf).expect("read") as u64;
                }
            }
            b
        });
        let t = start.elapsed().as_secs_f64();
        println!(
            "{threads} thread(s), {} largest files in 1M units, 128K reads (cold): {:.1} MiB/s ({:.3}s)",
            set.len(),
            mbs(bytes, t),
            t
        );
    }

    // N threads, warm: stat of every path, and reads of the start of 100
    // small files (what many processes looking up and opening the same
    // files look like)
    let paths: Vec<String> = tree.files.iter().map(|f| f.0.clone()).collect();
    let hot: Vec<&str> = {
        let mut total = 0;
        tree.files
            .iter()
            .rev()
            .take_while(|f| {
                total += f.1;
                total < 2 << 20
            })
            .take(100)
            .map(|f| f.0.as_str())
            .collect()
    };
    let p = fresh(dir, name);
    for f in &hot {
        read_all(&p, f, 64 << 10)?;
    }
    for threads in [1usize, 4, 8] {
        let rounds = 20;
        let start = Instant::now();
        par(threads, || {
            for _ in 0..rounds {
                for path in &paths {
                    p.stat(path).expect("stat");
                }
            }
            0
        });
        let t = start.elapsed().as_secs_f64();
        let n = threads * rounds * paths.len();
        println!(
            "{threads} thread(s), stat every file (warm): {:.2} M/s ({:.3}s)",
            n as f64 / t / 1e6,
            t
        );
    }
    for threads in [1usize, 4, 8] {
        let rounds = 200;
        let start = Instant::now();
        par(threads, || {
            let mut buf = vec![0u8; 4096];
            for _ in 0..rounds {
                for f in &hot {
                    p.read_at(f, 0, &mut buf).expect("read");
                }
            }
            0
        });
        let t = start.elapsed().as_secs_f64();
        let n = threads * rounds * hot.len();
        println!(
            "{threads} thread(s), 4K reads of {} small cached files (warm): {:.2} M/s ({:.3}s)",
            hot.len(),
            n as f64 / t / 1e6,
            t
        );
    }
    Ok(())
}

/// Run `f` on `threads` threads, returning the sum of their results.
fn par(threads: usize, f: impl Fn() -> u64 + Sync) -> u64 {
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..threads).map(|_| s.spawn(&f)).collect();
        hs.into_iter().map(|h| h.join().unwrap()).sum()
    })
}

/// Resident memory of this process, in KiB (Linux).
fn rss_kib() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
        .unwrap_or(0)
}

/// Touch `n` packages spread over the database: walk each one's tree and
/// read up to 4 MiB of its files, like a caller using many packages at
/// once. Reports what each package charged to the memory budget (opened:
/// hash table and fixed state; walked: listings and attributes; read:
/// caches), the total, and resident memory along the way.
fn many(dir: &str, n: usize, budget_mib: Option<u64>) -> apkg::Result<()> {
    use apkg::membudget::{cache_budget, cache_used, set_cache_budget};
    if let Some(b) = budget_mib {
        set_cache_budget(b << 20);
    }
    apkg::set_quiet(true);
    let db = Db::open(Config::new("main", dir))?;
    let names = db.list();
    let step = (names.len() / n.max(1)).max(1);
    let rss0 = rss_kib();
    println!("budget {} MiB", cache_budget() >> 20);
    let start = Instant::now();
    let mut done = 0;
    // (opened, walked, read) bytes charged by each package, while the
    // budget was not reached
    let mut charged: Vec<(u64, u64, u64, String)> = Vec::new();
    for name in names.iter().step_by(step).take(n) {
        let Ok(p) = db.find(name) else { continue };
        let u0 = cache_used();
        if p.stat("/").is_err() {
            continue;
        }
        let u1 = cache_used();
        let mut tree = Tree {
            files: Vec::new(),
            dirs: Vec::new(),
        };
        if walk(&p, "/", &mut tree).is_err() {
            continue;
        }
        let u2 = cache_used();
        let mut left: u64 = 4 << 20;
        for (path, size) in &tree.files {
            if left == 0 {
                break;
            }
            let mut buf = vec![0u8; (*size).min(left).min(1 << 20) as usize];
            let got = p.read_at(path, 0, &mut buf)?;
            left -= (got as u64).min(left);
        }
        let u3 = cache_used();
        if u3 <= cache_budget() && u1 >= u0 && u2 >= u1 && u3 >= u2 {
            charged.push((
                u1 - u0,
                u2 - u1,
                u3 - u2,
                format!("{} ({} files)", p.name(), tree.files.len()),
            ));
        }
        done += 1;
        if done % 25 == 0 {
            println!(
                "{done} packages: charged {:.1} MiB, rss {} MiB (+{} MiB)",
                cache_used() as f64 / (1 << 20) as f64,
                rss_kib() >> 10,
                rss_kib().saturating_sub(rss0) >> 10,
            );
        }
    }
    println!(
        "touched {done} packages in {:.2}s: charged {:.1} MiB, rss {} MiB (+{} MiB)",
        start.elapsed().as_secs_f64(),
        cache_used() as f64 / (1 << 20) as f64,
        rss_kib() >> 10,
        rss_kib().saturating_sub(rss0) >> 10,
    );
    if !charged.is_empty() {
        let kib = |v: u64| v as f64 / 1024.0;
        for (what, f) in [
            (
                "opened",
                (|c: &(u64, u64, u64, String)| c.0) as fn(&_) -> u64,
            ),
            ("walked", |c| c.1),
            ("read", |c| c.2),
            ("total", |c| c.0 + c.1 + c.2),
        ] {
            let mut v: Vec<u64> = charged.iter().map(f).collect();
            v.sort_unstable();
            let max = charged.iter().max_by_key(|c| f(c)).expect("not empty");
            println!(
                "per package, {what}: median {:.1} KiB, 90% {:.1} KiB, max {:.1} KiB ({})",
                kib(v[v.len() / 2]),
                kib(v[v.len() * 9 / 10]),
                kib(f(max)),
                max.3
            );
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if (4..=5).contains(&args.len()) && args[1] == "--many" {
        let n = args[2].parse().expect("package count");
        let budget = args.get(4).map(|b| b.parse().expect("budget in MiB"));
        if let Err(e) = many(&args[3], n, budget) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }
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
