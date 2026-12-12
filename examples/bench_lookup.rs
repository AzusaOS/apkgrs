//! Benchmark of name lookups and index queries (the database layer only:
//! no package is opened or downloaded).
//!
//! ```text
//! cargo run --release --example bench_lookup -- <data dir> [rounds | dump | scale]
//! ```
//!
//! With `dump` instead of a round count, the results of the lookups, inode
//! resolutions and queries are printed instead of timed: the output of two builds can be
//! compared. With `scale`, only the concurrent sections are run (once).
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
/// Repetitions of a section that can be repeated (the best is reported:
/// the machine may be busy).
const REPS: usize = 5;

/// Run `f` once per item, report the time per item. Sections that are not
/// "cold" nor "first" are run [`REPS`] times.
fn time<T>(label: &str, items: &[T], mut f: impl FnMut(&T) -> bool) -> Duration {
    let reps = if label.contains("cold") || label.contains("first") {
        1
    } else {
        REPS
    };
    let mut d = Duration::MAX;
    let mut ok = 0usize;
    for _ in 0..reps {
        let t = Instant::now();
        ok = 0;
        for i in items {
            ok += usize::from(f(i));
        }
        d = d.min(t.elapsed());
    }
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
    mut page: impl FnMut(&str) -> Vec<T>,
    key: impl Fn(&T) -> String,
    limit: usize,
) {
    let mut d = Duration::MAX;
    let (mut n, mut total) = (0, 0);
    for _ in 0..REPS {
        let t = Instant::now();
        (n, total) = pages(&mut page, &key, limit);
        d = d.min(t.elapsed());
    }
    println!(
        "{label:<44} {n:>8} pgs {:>10.3} ms {:>10.1} us/pg ({total} entries)",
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

/// Thread counts of the concurrent sections.
const THREADS: [usize; 5] = [1, 2, 4, 8, 16];

/// Run `pass(k, threads)` (thread `k`'s share of the work, returning how
/// many operations it did) 30 times on each of `threads` threads, for each
/// thread count; report the wall time per operation.
fn scale(what: &str, pass: impl Fn(usize, usize) -> usize + Sync) {
    const PASSES: usize = 30;
    for threads in THREADS {
        let (mut d, mut ops) = (Duration::MAX, 0);
        for _ in 0..REPS {
            let t = Instant::now();
            ops = std::thread::scope(|s| {
                let done: Vec<_> = (0..threads)
                    .map(|k| {
                        let pass = &pass;
                        s.spawn(move || (0..PASSES).map(|_| pass(k, threads)).sum::<usize>())
                    })
                    .collect();
                done.into_iter().map(|h| h.join().unwrap()).sum()
            });
            d = d.min(t.elapsed());
        }
        println!(
            "{:<44} {:>8} ops {:>10.3} ms {:>10.1} ns/op (wall)",
            format!("{what}, {threads} threads (warm)"),
            ops,
            d.as_secs_f64() * 1e3,
            d.as_nanos() as f64 / ops.max(1) as f64
        );
    }
}

/// Inode numbers of the packages `names` resolve to (looked up first):
/// each package's symlink, root, a middle inode and its last one, then
/// numbers past every package.
fn inode_sample(db: &Db, names: &[String]) -> Vec<u64> {
    let mut v = Vec::new();
    for n in names {
        if let Ok(p) = db.find(n) {
            let (s, c) = (p.start_ino(), u64::from(p.inode_count()));
            v.extend([s, s + 1, s + 1 + c / 2, s + c]);
        }
    }
    let end = v.iter().max().copied().unwrap_or(0) + 1;
    v.extend((0..100).map(|i| end + i * 1000));
    v
}

/// The concurrent sections: warm lookups and inode resolutions, the same
/// work split between threads.
fn scale_all(db: &Db, full: &[String], bases: &[String], misses: &[String]) {
    let inos = inode_sample(db, full);
    // (the first 20000) inodes of the largest package, which every thread
    // resolves
    let hot: Vec<u64> = full
        .iter()
        .filter_map(|n| db.find(n).ok())
        .max_by_key(|p| p.inode_count())
        .map(|p| {
            let n = u64::from(p.inode_count()).min(20_000);
            (p.start_ino()..=p.start_ino() + n).collect()
        })
        .unwrap_or_default();
    // thread `k` of `t` takes the `k`th of `t` consecutive runs of `items`
    fn share<T>(items: &[T], k: usize, t: usize) -> &[T] {
        items
            .chunks(items.len().div_ceil(t).max(1))
            .nth(k)
            .unwrap_or(&[])
    }
    let lookups = |items: &[String], k: usize, t: usize| {
        let items = share(items, k, t);
        for n in items {
            let _ = db.lookup(n);
        }
        items.len()
    };
    let nodes = |inos: &[u64]| {
        for &i in inos {
            let _ = db.inode_owner(i);
        }
        inos.len()
    };
    scale("exact", |k, t| lookups(full, k, t));
    scale("partial", |k, t| lookups(bases, k, t));
    scale("misses", |k, t| lookups(misses, k, t));
    scale("node()", |k, t| nodes(share(&inos, k, t)));
    // every thread on the same package (inherent sharing: its counts)
    scale("node(), all threads in one package", |_, _| nodes(&hot));
}

/// Print what lookups and queries answer.
fn dump(db: &Db, ao: ArchOs) {
    let names = db.list();
    let mut queries: Vec<String> = Vec::new();
    for n in &names {
        let b = unversioned(n);
        queries.push(n.clone());
        // every prefix ending at a `.` or inside a run of digits
        for (i, c) in n.char_indices() {
            if c == '.' || (i > b.len() && c.is_ascii_digit()) {
                queries.push(n[..i].to_string());
            }
        }
        queries.push(format!("{b}.linux.amd64"));
        queries.push(format!("{b}.linux.arm64"));
    }
    queries.sort();
    queries.dedup();
    for channel in [apkg::DEFAULT_CHANNEL, apkg::LATEST_CHANNEL] {
        db.set_channel(channel);
        for q in &queries {
            let r = match db.lookup(q) {
                Ok(apkg::Lookup::PackageRoot(p)) => format!("root {} @{}", p.name(), p.start_ino()),
                Ok(apkg::Lookup::PackageLink(p)) => format!("link {} @{}", p.name(), p.start_ino()),
                Ok(l) => format!("{l:?}"),
                Err(e) => format!("error {e}"),
            };
            println!("lookup {channel} {q}: {r}");
        }
    }
    db.set_channel(apkg::DEFAULT_CHANNEL);
    for i in inode_sample(db, &names) {
        match db.inode_owner(i) {
            Some((p, local)) => println!("node {i}: {} {local}", p.name()),
            None => println!("node {i}: none"),
        }
    }
    let mut prefixes: Vec<String> = vec![String::new(), "sys-".into(), "x11-".into(), "z".into()];
    for n in names.iter().step_by(97) {
        for (i, c) in n.char_indices() {
            if c == '.' || c.is_ascii_digit() {
                prefixes.push(n[..i + 1].to_string());
                prefixes.push(n[..i].to_string());
            }
        }
    }
    prefixes.sort();
    prefixes.dedup();
    for prefix in &prefixes {
        for all in [true, false] {
            for limit in [1, 7, 512] {
                let mut after = String::new();
                loop {
                    let page = db.list_packages(ao, prefix, &after, all, limit).unwrap();
                    for p in &page {
                        println!(
                            "packages {prefix:?} {all} {limit}: {} {} {} {} {}",
                            p.name, p.base, p.size, p.current, p.unsigned
                        );
                    }
                    if page.len() < limit {
                        break;
                    }
                    after = page.last().unwrap().name.clone();
                }
                if limit == 1 && prefix.is_empty() {
                    break;
                }
            }
        }
    }
    let mut after = String::new();
    loop {
        let page = db.list_provided(ao, "", &after, false, 512).unwrap();
        for p in &page {
            println!("provided-list: {p:?}");
            for q in db.provided(ao, &p.path).unwrap() {
                println!("provided {}: {q:?}", p.path);
            }
        }
        if page.len() < 512 {
            break;
        }
        after = page.last().unwrap().path.clone();
    }
    for prefix in ["", "lib64/", "share/man/", "bin/py"] {
        let mut after = String::new();
        loop {
            let page = db.list_provided(ao, prefix, &after, true, 50).unwrap();
            for p in &page {
                println!("provided-collapsed {prefix}: {p:?}");
            }
            if page.len() < 50 {
                break;
            }
            after = page.last().unwrap().path.clone();
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let dir = args
        .get(1)
        .expect("usage: bench_lookup <data dir> [rounds | dump | scale]");
    let only_scale = args.get(2).is_some_and(|a| a == "scale");
    let rounds: usize = match args.get(2) {
        _ if only_scale => 1,
        a => a.and_then(|s| s.parse().ok()).unwrap_or(3),
    };
    apkg::set_quiet(true);
    let amd64 = ArchOs::parse("linux.amd64").unwrap();
    if args.get(2).is_some_and(|a| a == "dump") {
        dump(&open(dir, None), amd64);
        return;
    }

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
        if only_scale {
            let db = open(dir, None);
            scale_all(&db, &full, &bases, &misses);
            continue;
        }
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

        scale_all(&db, &full, &bases, &misses);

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

    if only_scale {
        return;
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
