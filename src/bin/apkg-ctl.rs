//! `apkg-ctl`: query the running `apkg` daemon from scripts, through
//! ioctls on its mount (see `apkg::provides`). Output is tab-separated,
//! one line per result.

use std::path::PathBuf;
use std::process::exit;

fn usage() -> ! {
    eprintln!(
        "usage: apkg-ctl [-db <name>] [-base <dir>] <command> [args]\n\
         \n\
         Queries the running apkg daemon (mounted on <base>/<db>; default: /pkg/main,\n\
         or ~/pkg/main when only that one is mounted).\n\
         \n\
         commands:\n  \
           provides <path>         packages that provide <path> (e.g. bin/python3), best first\n  \
           ls [-d] [<prefix>]      provided paths starting with <prefix> (e.g. man/man1/a);\n  \
                                   -d: list each directory past <prefix> once\n  \
           packages [-a] [<prefix>]\n  \
                                   packages whose full name starts with <prefix>, the\n  \
                                   current version of each; -a: every version\n\
         \n\
         output (tab-separated):\n  \
           provides, ls: path, package, octal mode, size, current|older, symlink target\n  \
                         (\"older\": only another version than the one the package's\n  \
                         name resolves to has it)\n  \
           packages:     full name, name without version, size, current|older,\n  \
                         signed|unsigned\n\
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
    let mut args = std::env::args().skip(1).peekable();
    while let Some(a) = args.next_if(|a| a.starts_with('-')) {
        match a.trim_start_matches('-') {
            "db" => db = args.next().unwrap_or_else(|| usage()),
            "base" => base = Some(PathBuf::from(args.next().unwrap_or_else(|| usage()))),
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
    let mut out = String::new();
    let res = match cmd.as_str() {
        "provides" => {
            let path = arg.unwrap_or_else(|| usage());
            apkg::provides::query(&m, &path).map(|l| provided(&mut out, &l))
        }
        "ls" => apkg::provides::list(&m, arg.as_deref().unwrap_or(""), flag("-d"))
            .map(|l| provided(&mut out, &l)),
        _ => apkg::provides::packages(&m, arg.as_deref().unwrap_or(""), flag("-a")).map(|l| {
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
        }),
    };
    match res {
        Ok(n) => {
            print!("{out}");
            exit(if n == 0 { 1 } else { 0 })
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => exit(1),
        Err(e) => {
            eprintln!("apkg-ctl: {}: {e}", m.display());
            exit(2)
        }
    }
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
