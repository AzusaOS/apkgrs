//! `apkg-ctl`: query the running `apkg` daemon from scripts, through
//! ioctls on its mount (see `apkg::provides`). Output is tab-separated,
//! one line per result.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::exit;

use apkg::ArchOs;

fn usage() -> ! {
    eprintln!(
        "usage: apkg-ctl [-db <name>] [-base <dir>] [-platform <os.arch>] <command> [args]\n\
         \n\
         Queries the running apkg daemon (mounted on <base>/<db>; default: /pkg/main,\n\
         or ~/pkg/main when only that one is mounted).\n\
         \n\
         Queries cover the database of -platform (e.g. linux.arm64), which the daemon\n\
         loads if needed. Without it: this machine's platform, then <os>.any and\n\
         any.any (architecture-independent packages), in that order.\n\
         \n\
         commands:\n  \
           provides <path>         packages that provide <path> (e.g. bin/python3), best first\n  \
           ls [-d] [<prefix>]      provided paths starting with <prefix> (e.g. man/man1/a);\n  \
                                   -d: list each directory past <prefix> once\n  \
           packages [-a] [<prefix>]\n  \
                                   packages whose full name starts with <prefix>, the\n  \
                                   current version of each; -a: every version\n  \
           databases               the loaded databases (the host platform's, and those\n  \
                                   of other platforms looked up since)\n  \
           status                  the daemon's version, build date, platform, channel,\n  \
                                   repository and whether it is reachable\n\
         \n\
         output (tab-separated):\n  \
           provides, ls: path, package, octal mode, size, current|older, symlink target\n  \
                         (\"older\": only another version than the one the package's\n  \
                         name resolves to has it)\n  \
           packages:     full name, name without version, size, current|older,\n  \
                         signed|unsigned\n  \
           databases:    platform, name, version, package count, primary|other\n  \
           status:       key, value (version, build, platform, database, channel,\n  \
                         prefix, repository: reachable|unreachable|offline,\n  \
                         cache_mem_used, cache_mem_budget)\n\
         \n\
         exit status: 0 found, 1 nothing found, 2 error"
    );
    exit(2)
}

/// The mount to ask: `<base>/<db>`, or the first of `/pkg/<db>` and
/// `~/pkg/<db>` that is mounted.
fn mount(db: &str, base: Option<PathBuf>) -> PathBuf {
    let mounted = |m: &PathBuf| m.join("ld.so.cache").exists();
    if let Some(b) = base {
        return b.join(db);
    }
    let system = PathBuf::from("/pkg").join(db);
    let user = std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join("pkg").join(db));
    [Some(system.clone()), user]
        .into_iter()
        .flatten()
        .find(mounted)
        .unwrap_or(system)
}

fn state(current: bool) -> &'static str {
    if current { "current" } else { "older" }
}

fn main() {
    let mut db = "main".to_string();
    let mut base = None;
    let mut platform = None;
    let mut args = std::env::args().skip(1).peekable();
    while let Some(a) = args.next_if(|a| a.starts_with('-')) {
        match a.trim_start_matches('-') {
            "db" => db = args.next().unwrap_or_else(|| usage()),
            "base" => base = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
            "platform" => {
                let p = args.next().unwrap_or_else(|| usage());
                match ArchOs::parse(&p) {
                    Some(ao) => platform = Some(ao),
                    None => {
                        eprintln!("apkg-ctl: unknown platform {p:?} (e.g. linux.amd64)");
                        exit(2)
                    }
                }
            }
            "h" | "help" => usage(),
            _ => usage(),
        }
    }
    let cmd = args.next().unwrap_or_else(|| usage());
    let mut flags = Vec::new();
    while let Some(f) = args.next_if(|a| a.starts_with('-')) {
        flags.push(f);
    }
    let arg = args.next();
    if args.next().is_some() {
        usage();
    }
    let flag = |f: &str| flags.iter().any(|x| x == f);
    let allowed: &[&str] = match cmd.as_str() {
        "provides" => &[],
        "ls" => &["-d"],
        "packages" => &["-a"],
        "databases" | "status" => &[],
        _ => usage(),
    };
    if flags.iter().any(|f| !allowed.contains(&f.as_str())) {
        usage();
    }
    let m = mount(&db, base);
    if !m.join("ld.so.cache").exists() {
        eprintln!("apkg-ctl: {} is not mounted", m.display());
        exit(2)
    }
    let platforms = match platform {
        Some(p) => vec![p],
        None => apkg::provides::default_platforms(),
    };
    let mut out = String::new();
    let res = match cmd.as_str() {
        "provides" => {
            let path = arg.unwrap_or_else(|| usage());
            each(&m, &platforms, |m, p| {
                match apkg::provides::query(m, p, &path) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
                    r => r,
                }
            })
            .map(|l| provided(&mut out, &l.concat()))
        }
        "ls" => {
            let prefix = arg.as_deref().unwrap_or("");
            each(&m, &platforms, |m, p| {
                apkg::provides::list(m, p, prefix, flag("-d"))
            })
            .map(|lists| {
                // one entry per path, from the first platform that has it
                let mut merged = BTreeMap::new();
                for e in lists.into_iter().flatten() {
                    merged.entry(e.path.clone()).or_insert(e);
                }
                provided(&mut out, &merged.into_values().collect::<Vec<_>>())
            })
        }
        "status" => {
            if arg.is_some() {
                usage();
            }
            apkg::provides::status(&m).map(|l| {
                for (k, v) in &l {
                    out.push_str(&format!("{k}\t{v}\n"));
                }
                l.len()
            })
        }
        "databases" => {
            if arg.is_some() {
                usage();
            }
            apkg::provides::databases(&m).map(|l| {
                for d in &l {
                    let kind = if d.primary { "primary" } else { "other" };
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{kind}\n",
                        d.archos, d.name, d.version, d.packages
                    ));
                }
                l.len()
            })
        }
        _ => {
            let prefix = arg.as_deref().unwrap_or("");
            each(&m, &platforms, |m, p| {
                apkg::provides::packages(m, p, prefix, flag("-a"))
            })
            .map(|lists| {
                let l = lists.concat();
                for p in &l {
                    let kind = if p.unsigned { "unsigned" } else { "signed" };
                    out.push_str(&format!(
                        "{}\t{}\t{}\t{}\t{kind}\n",
                        p.name,
                        p.base,
                        p.size,
                        state(p.current)
                    ));
                }
                l.len()
            })
        }
    };
    match res {
        Ok(n) => {
            print!("{out}");
            exit(if n == 0 { 1 } else { 0 })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => exit(1),
        // ENOTTY: a daemon older than this request
        Err(e) if e.raw_os_error() == Some(25) => {
            eprintln!(
                "apkg-ctl: the daemon on {} does not support `{cmd}`: it is an older version",
                m.display()
            );
            exit(2)
        }
        // ENXIO: the daemon could not load that platform's database
        Err(e) if e.raw_os_error() == Some(6) => {
            eprintln!("apkg-ctl: the repository has no {} database", platforms[0]);
            exit(2)
        }
        Err(e) => {
            eprintln!("apkg-ctl: {}: {e}", m.display());
            exit(2)
        }
    }
}

/// Run `f` for each platform, in order. The first one's failure is the
/// result; the fallbacks after it (`<os>.any`, `any.any`) are skipped
/// when they fail (not in the repository, or offline).
fn each<T>(
    m: &Path,
    platforms: &[ArchOs],
    f: impl Fn(&Path, Option<ArchOs>) -> std::io::Result<Vec<T>>,
) -> std::io::Result<Vec<Vec<T>>> {
    let mut out = Vec::new();
    for (i, &p) in platforms.iter().enumerate() {
        match f(m, Some(p)) {
            Ok(l) => out.push(l),
            Err(e) if i == 0 => return Err(e),
            Err(_) => {}
        }
    }
    Ok(out)
}

/// Print provided paths; returns how many.
fn provided(out: &mut String, list: &[apkg::Provided]) -> usize {
    for p in list {
        out.push_str(&format!(
            "{}\t{}\t{:o}\t{}\t{}",
            p.path,
            p.package,
            p.mode,
            p.size,
            state(p.current)
        ));
        if let Some(t) = &p.symlink {
            out.push('\t');
            out.push_str(t);
        }
        out.push('\n');
    }
    list.len()
}
