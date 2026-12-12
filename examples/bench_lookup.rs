//! Benchmark of name lookups and index queries (the database layer only:
//! no package is opened or downloaded).
//!
//! ```text
//! cargo run --release --example bench_lookup -- <data dir> [rounds]
//! ```
//!
//! `<data dir>` holds the local indexes (`main.linux.amd64.apkgdb`, ...).
//! It is opened offline, read-only in practice (nothing is downloaded, so
//! nothing is written). "cold" sections run on a freshly opened [`Db`],
//! "warm" ones repeat the same work on the same `Db`.

use std::time::{Duration, Instant};

use apkg::{ArchOs, Config, Db};

fn open(dir: &str, unsigned: Option<&std::path::Path>) -> Db {
    let mut cfg = Config::new("main", dir);
    cfg.offline = true;
    cfg.archos = ArchOs::parse("linux.amd64").unwrap();
    cfg.unsigned = unsigned.map(Into::into);
    Db::open(cfg).expect("open the database")
}

/// Run `f` once per item, report the time per item.
fn time<T>(label: &str, items: &[T], mut f: impl FnMut(&T) -> bool) -> Duration {
    let t = Instant::now();
    let mut ok = 0usize;
    for i in items {
        ok += usize::from(f(i));
    }
    let d = t.elapsed();
    let per = d.as_nanos() as f64 / items.len().max(1) as f64;
    println!(
        "{label:<44} {:>8} ops {:>10.3} ms {:>10.0} ns/op ({ok} ok)",
        items.len(),
        d.as_secs_f64() * 1e3,
        per
    );
    d
}

/// Page through a listing to its end; returns (pages, entries).
fn pages<T>(
    mut page: impl FnMut(&str) -> Vec<T>,
    key: impl Fn(&T) -> String,
    limit: usize,
) -> (usize, usize) {
    let mut after = String::new();
    let (mut n, mut total) = (0, 0);
    loop {
        let p = page(&after);
        n += 1;
        total += p.len();
        if p.len() < limit {
            return (n, total);
        }
        after = key(p.last().unwrap());
    }
}

fn time_pages<T>(
    label: &str,
    page: impl FnMut(&str) -> Vec<T>,
    key: impl Fn(&T) -> String,
    limit: usize,
) {
    let t = Instant::now();
    let (n, total) = pages(page, key, limit);
    let d = t.elapsed();
    println!(
        "{label:<44} {n:>8} pgs {:>10.3} ms {:>10.0} us/pg ({total} entries)",
        d.as_secs_f64() * 1e3,
        d.as_micros() as f64 / n as f64
    );
}

fn lookup(db: &Db) -> impl FnMut(&String) -> bool + '_ {
    move |n: &String| db.lookup(n).is_ok()
}

fn unversioned(full: &str) -> &str {
    match full.match_indices('.').nth(2) {
        Some((i, _)) => &full[..i],
        None => full,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = args
        .get(1)
        .expect("usage: bench_lookup <data dir> [rounds]");
    let rounds: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(3);
    apkg::set_quiet(true);
    let amd64 = ArchOs::parse("linux.amd64").unwrap();

    let t = Instant::now();
    let db = open(dir, None);
    println!("open: {:.3} ms", t.elapsed().as_secs_f64() * 1e3);

    let names = db.list();
    let full: Vec<String> = names.clone();
    let mut bases: Vec<String> = names.iter().map(|n| unversioned(n).to_string()).collect();
    bases.dedup();
    // partial names with part of the version: `<base>.<major>`
    let partial_ver: Vec<String> = names
        .iter()
        .filter_map(|n| {
            let b = unversioned(n);
            let rest = n.strip_prefix(b)?.strip_prefix('.')?;
            let major = rest.split('.').next()?;
            Some(format!("{b}.{major}"))
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let suffixed: Vec<String> = bases.iter().map(|b| format!("{b}.linux.amd64")).collect();
    let misses: Vec<String> = bases
        .iter()
        .map(|b| format!("{b}x.9.9.9"))
        .chain((0..2000).map(|i| format!("lib{i}.so")))
        .collect();
    let other: Vec<String> = bases
        .iter()
        .take(2000)
        .map(|b| format!("{b}.linux.arm64"))
        .collect();
    let missing_platform: Vec<String> = bases
        .iter()
        .take(2000)
        .map(|b| format!("{b}.darwin.arm64"))
        .collect();
    println!(
        "{} names, {} bases, {} partial versions",
        full.len(),
        bases.len(),
        partial_ver.len()
    );

    for round in 0..rounds {
        println!("--- round {round} ---");
        let db = open(dir, None);
        time("exact full name (cold)", &full, lookup(&db));
        time("exact full name (warm)", &full, lookup(&db));
        let db = open(dir, None);
        time("partial: base (cold)", &bases, lookup(&db));
        time("partial: base (warm)", &bases, lookup(&db));
        time("partial: base.major (warm-ish)", &partial_ver, lookup(&db));
        time("partial: base.linux.amd64", &suffixed, lookup(&db));
        time("misses", &misses, lookup(&db));
        time("other platform .linux.arm64 (first)", &other, lookup(&db));
        time("other platform .linux.arm64 (again)", &other, lookup(&db));
        time(
            "missing platform .darwin.arm64",
            &missing_platform,
            lookup(&db),
        );
        db.set_channel(apkg::LATEST_CHANNEL);
        time("partial: base, latest channel", &bases, lookup(&db));
        db.set_channel(apkg::DEFAULT_CHANNEL);

        // concurrent warm lookups
        let threads = 8;
        let t = Instant::now();
        std::thread::scope(|s| {
            for k in 0..threads {
                let (db, full, bases) = (&db, &full, &bases);
                s.spawn(move || {
                    for (i, n) in full.iter().enumerate() {
                        if i % threads == k {
                            let _ = db.lookup(n);
                            let _ = db.lookup(&bases[i % bases.len()]);
                        }
                    }
                });
            }
        });
        let d = t.elapsed();
        println!(
            "{:<44} {:>8} ops {:>10.3} ms {:>10.0} ns/op (wall)",
            format!("{threads} threads, exact + partial (warm)"),
            full.len() * 2,
            d.as_secs_f64() * 1e3,
            d.as_nanos() as f64 / (full.len() * 2) as f64
        );

        // provided paths
        let db = open(dir, None);
        let t = Instant::now();
        let all_paths: Vec<String> = {
            let mut v = Vec::new();
            let mut after = String::new();
            loop {
                let p = db.list_provided(amd64, "", &after, false, 512).unwrap();
                let n = p.len();
                v.extend(p.into_iter().map(|p| p.path));
                if n < 512 {
                    break;
                }
                after = v.last().unwrap().clone();
            }
            v
        };
        println!(
            "{:<44} {:>8} pth {:>10.3} ms (cold, decodes the table)",
            "list_provided: everything",
            all_paths.len(),
            t.elapsed().as_secs_f64() * 1e3
        );
        let sample: Vec<&String> = all_paths.iter().step_by(7).collect();
        time("provided()", &sample, |p| {
            db.provided(amd64, p).is_ok_and(|v| !v.is_empty())
        });
        time_pages(
            "list_provided pages \"\" (512)",
            |a| db.list_provided(amd64, "", a, false, 512).unwrap(),
            |p| p.path.clone(),
            512,
        );
        time_pages(
            "list_provided pages \"lib64/\" collapse",
            |a| db.list_provided(amd64, "lib64/", a, true, 512).unwrap(),
            |p| p.path.clone(),
            512,
        );
        for (prefix, label) in [
            ("", "\"\""),
            ("sys-", "\"sys-\""),
            ("x11-", "\"x11-\""),
            ("dev-lang.python.", "\"dev-lang.python.\""),
        ] {
            for all in [true, false] {
                time_pages(
                    &format!(
                        "list_packages {label} {}",
                        if all { "all" } else { "current" }
                    ),
                    |a| db.list_packages(amd64, prefix, a, all, 512).unwrap(),
                    |p| p.name.clone(),
                    512,
                );
            }
        }
    }

    // unsigned images configured: a directory of images that are not
    // squashfs (skipped, but scanned)
    let udir = std::env::temp_dir().join(format!("bench-lookup-unsigned-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&udir);
    for i in 0..50 {
        let _ = std::fs::write(
            udir.join(format!("test.pkg{i}.core.1.{i}.linux.amd64.squashfs")),
            b"not a squashfs image",
        );
    }
    let db = open(dir, Some(&udir));
    println!("--- unsigned directory configured (50 bad images) ---");
    time("exact full name (cold)", &full, lookup(&db));
    time("exact full name (warm)", &full, lookup(&db));
    time("partial: base (warm)", &bases, lookup(&db));
    time("misses", &misses, lookup(&db));
    let _ = std::fs::remove_dir_all(&udir);
}
