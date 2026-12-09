//! `apkg` daemon: mounts the AzusaOS package database on `/pkg/<db>`
//! (or `~/pkg/<db>` for non-root users), keeps it updated, and answers on a
//! small HTTP control socket.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use apkg::__private::sys;
use apkg::fuse::{Handoff, Mount, MountOptions, Server};
use apkg::{ArchOs, Config, Db, log};
use oscall::fs::linux::{MountFlags, UnmountFlags};
use oscall::process::unix::{Limit, Resource};

const UPDATE_INTERVAL: Duration = Duration::from_secs(3600);

/// Build date tag (`YYYYMMDDhhmmss`), or `unknown`; see build.rs.
const DATE_TAG: &str = env!("APKG_DATE_TAG");

/// Present in every build of this daemon. The self-updater only installs a
/// binary that contains it, so it never swaps this daemon for the Go one
/// (or anything else) shipped under the same package name.
static SELF_UPDATE_MARKER: &[u8] = b"apkgrs:self-update-compatible:v1";

struct Opts {
    db: String,
    data: Option<PathBuf>,
    base: Option<PathBuf>,
    prefix: Option<String>,
    threads: usize,
    ctrl: bool,
    channel: String,
    self_update: bool,
    /// Evict cached packages unused this long (zero: never).
    cache_age: Duration,
}

fn usage() -> ! {
    eprintln!(
        "usage: apkg [options]\n\
         \n\
         Mounts the AzusaOS package database and keeps it updated.\n\
         \n\
         options:\n  \
           -db <name>        database name (default: main)\n  \
           -data <dir>       data/cache directory (default: /var/lib/apkg, or ~/.cache/apkg)\n  \
           -base <dir>       mount base directory (default: /pkg, or ~/pkg)\n  \
           -prefix <url>     repository URL prefix (default: {})\n  \
           -threads <n>      FUSE worker threads (default: 8)\n  \
           -channel <name>   release channel for version pins (default: stable;\n  \
                             \"latest\" ignores pins)\n  \
           -no_ctrl          do not open the control socket\n  \
           -no_self_update   do not install newer apkg builds from azusa.apkg.core\n  \
           -cache_days <n>   hourly (and on SIGHUP), delete cached packages unused for\n  \
                             n days, fractions allowed (default: 0, keep everything)\n  \
           -version          print version and exit",
        apkg::DEFAULT_PREFIX
    );
    std::process::exit(2)
}

fn parse_args() -> Opts {
    let mut o = Opts {
        db: "main".into(),
        data: None,
        base: None,
        prefix: None,
        threads: 8,
        ctrl: true,
        channel: apkg::DEFAULT_CHANNEL.into(),
        self_update: true,
        cache_age: Duration::ZERO,
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let flag = a.trim_start_matches('-');
        let (flag, inline) = match flag.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (flag.to_string(), None),
        };
        let mut val = || {
            inline
                .clone()
                .or_else(|| args.next())
                .unwrap_or_else(|| usage())
        };
        match flag.as_str() {
            "db" => o.db = val(),
            "data" | "path" => o.data = Some(val().into()),
            "base" => o.base = Some(val().into()),
            "prefix" => o.prefix = Some(val()),
            "threads" => o.threads = val().parse().unwrap_or_else(|_| usage()),
            "no_ctrl" => o.ctrl = false,
            "channel" => o.channel = val(),
            "no_self_update" => o.self_update = false,
            "cache_days" => {
                o.cache_age = val()
                    .parse::<f64>()
                    .ok()
                    .and_then(|d| Duration::try_from_secs_f64(d * 86400.0).ok())
                    .unwrap_or_else(|| usage())
            }
            "load_unsigned" => {
                log!("apkg: -load_unsigned is not supported by this version, ignored")
            }
            "version" | "v" => {
                println!("apkg {} ({DATE_TAG})", apkg::VERSION);
                std::process::exit(0)
            }
            _ => usage(),
        }
    }
    o
}

/// Default data and mount locations, as the Go daemon chose them.
fn default_paths(root: bool) -> (PathBuf, PathBuf) {
    let mut data = PathBuf::from("/var/lib/apkg");
    let mut base = PathBuf::from("/pkg");
    if root {
        // a /mnt/<x>/AZUSA directory means we're on a live/installed media
        if let Ok(rd) = std::fs::read_dir("/mnt") {
            let mut names: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            names.sort();
            for d in names {
                if d.join("AZUSA").is_dir() {
                    data = d.join("AZUSA/apkg");
                    break;
                }
            }
        }
    } else if let Some(h) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
        let h = PathBuf::from(h);
        data = h.join(".cache/apkg");
        base = h.join("pkg");
    }
    (data, base)
}

/// Mounts the FUSE filesystem, optionally under an overlay when
/// `<base>/.<db>-rw` exists (root only).
struct Mounted {
    server: Arc<Server>,
    overlay: Option<PathBuf>,
}

/// Take over a mount handed over by a previous process (graceful restart).
fn adopt(db: &Db, h: &Handoff, base: &Path, name: &str) -> std::io::Result<Mounted> {
    let server = Server::adopt(db.clone(), h)?;
    // the overlay (if any) stays mounted across the exec
    let overlay = (h.mountpoint() == base.join(format!(".{name}-ro"))).then(|| base.join(name));
    log!(
        "apkgfs: took over FUSE connection on {}",
        h.mountpoint().display()
    );
    Ok(Mounted { server, overlay })
}

fn mount(db: &Db, base: &Path, name: &str, root: bool) -> std::io::Result<Mounted> {
    let target = base.join(name);
    let rw = base.join(format!(".{name}-rw"));
    let mut fuse_point = target.clone();
    let mut overlay = None;
    if root && rw.is_dir() {
        let ro = base.join(format!(".{name}-ro"));
        let work = base.join(format!(".{name}-work"));
        if std::fs::create_dir_all(&ro).is_ok() && std::fs::create_dir_all(&work).is_ok() {
            fuse_point = ro;
            overlay = Some((rw, work));
        }
    }
    let m = Mount::new(&fuse_point, &MountOptions::default())?;
    let server = Server::new(db.clone(), m);
    let mut ov = None;
    if let Some((rw, work)) = overlay {
        std::fs::create_dir_all(&target)?;
        let data = format!(
            "lowerdir={},upperdir={},workdir={}",
            fuse_point.display(),
            rw.display(),
            work.display()
        );
        if let Err(e) = oscall::fs::linux::mount(
            "overlay",
            &*target.to_string_lossy(),
            "overlay",
            MountFlags::NO_ATIME,
            &data,
        ) {
            let _ = server.unmount();
            return Err(e.into());
        }
        ov = Some(target.clone());
    }
    log!("apkgfs: filesystem mounted on {}", target.display());
    Ok(Mounted {
        server,
        overlay: ov,
    })
}

/// Raise RLIMIT_NOFILE to `n` (soft and hard). Without the privilege to
/// raise the hard limit, the soft limit is raised as far as the hard limit
/// allows. Returns the resulting soft limit.
fn set_nofile_limit(n: u64) -> std::io::Result<u64> {
    const EPERM: i32 = 1;
    let want = Limit {
        soft: Some(n),
        hard: Some(n),
    };
    match oscall::process::unix::set_limit(Resource::OpenFiles, want) {
        Ok(()) => Ok(n),
        Err(e) if e.raw_os_error() == EPERM => {
            let cur = oscall::process::unix::limit(Resource::OpenFiles)?;
            let soft = cur.hard.map_or(n, |hard| n.min(hard));
            oscall::process::unix::set_limit(
                Resource::OpenFiles,
                Limit {
                    soft: Some(soft),
                    hard: cur.hard,
                },
            )?;
            Ok(soft)
        }
        Err(e) => Err(e.into()),
    }
}

fn main() {
    let opts = parse_args();
    log!(
        "apkg: Starting apkg daemon version {} built on {DATE_TAG}",
        apkg::VERSION
    );
    std::hint::black_box(SELF_UPDATE_MARKER);
    // single-threaded so far: safe to edit the environment
    let handoff = unsafe { Handoff::from_env() };
    let exe = std::env::current_exe().ok();

    // Block the signals we handle before any thread exists, so every thread
    // inherits the mask and they are only delivered through the signalfd.
    let mut sigs = match sys::signalfd(&[sys::SIGINT, sys::SIGTERM, sys::SIGHUP, sys::SIGUSR2]) {
        Ok(f) => Some(f),
        Err(e) => {
            log!("apkg: signal handling unavailable: {e}");
            None
        }
    };
    match set_nofile_limit(65536) {
        Ok(n) if n < 65536 => log!("apkg: file descriptor limit is {n}"),
        Ok(_) => {}
        Err(e) => log!("apkg: failed to raise file descriptor limit: {e}"),
    }

    let root = oscall::process::linux::effective_user_id() == 0;
    let (data, base) = default_paths(root);
    let data = opts.data.clone().unwrap_or(data);
    let base = opts.base.clone().unwrap_or(base);

    let mut cfg = Config::new(&opts.db, &data);
    if let Some(p) = &opts.prefix {
        cfg.prefix = if p.ends_with('/') {
            p.clone()
        } else {
            format!("{p}/")
        };
    }
    cfg.channel = opts.channel.clone();
    let db = match Db::open(cfg) {
        Ok(db) => db,
        Err(e) => {
            log!("db: failed to load: {e}");
            std::process::exit(1);
        }
    };

    let mounted = match &handoff {
        Some(h) => adopt(&db, h, &base, &opts.db),
        None => mount(&db, &base, &opts.db, root),
    };
    let mounted = match mounted {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Mount fail: {e}");
            std::process::exit(1);
        }
    };

    let srv = mounted.server.clone();
    let threads = opts.threads;
    let serve = std::thread::Builder::new()
        .name("fuse".into())
        .spawn(move || srv.run(threads))
        .expect("spawn fuse");

    // periodic updates
    {
        let db = db.clone();
        let cache_age = opts.cache_age;
        std::thread::Builder::new()
            .name("updater".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(UPDATE_INTERVAL);
                    maintenance(&db, cache_age);
                }
            })
            .expect("spawn updater");
    }

    if opts.ctrl {
        listen_ctrl(db.clone(), if root { 100 } else { 10000 });
    }

    let state_file = data.join(".apkg-handoff");
    if opts.self_update {
        match &exe {
            Some(exe) => {
                let (exe, srv, core) = (
                    exe.clone(),
                    mounted.server.clone(),
                    base.join(&opts.db).join("azusa.apkg.core"),
                );
                let state_file = state_file.clone();
                std::thread::Builder::new()
                    .name("self-update".into())
                    .spawn(move || self_updater(&core, &exe, &srv, &state_file))
                    .expect("spawn self-update");
            }
            None => log!("apkg: self-update disabled: cannot determine executable path"),
        }
    }

    // main loop: signals
    match sigs.as_mut() {
        Some(f) => loop {
            match sys::read_signal(f) {
                Ok(sys::SIGHUP) => {
                    let db = db.clone();
                    let cache_age = opts.cache_age;
                    std::thread::spawn(move || maintenance(&db, cache_age));
                }
                Ok(sys::SIGUSR2) => match &exe {
                    Some(exe) => {
                        log!("apkg: performing graceful restart...");
                        let e = mounted.server.graceful_exec(exe, &state_file);
                        log!("apkg: graceful restart failed: {e}");
                    }
                    None => log!("apkg: graceful restart unavailable: unknown executable path"),
                },
                Ok(_) => break,
                Err(e) => {
                    log!("apkg: reading signals failed: {e}");
                    let _ = serve.join();
                    return;
                }
            }
        },
        None => {
            let _ = serve.join();
            return;
        }
    }

    log!("apkg: shutting down...");
    if let Some(ov) = &mounted.overlay
        && let Err(e) = oscall::fs::linux::unmount(&*ov.to_string_lossy(), UnmountFlags::DETACH)
            .map_err(std::io::Error::from)
    {
        log!("apkg: failed to unmount overlay: {e}");
    }
    if let Err(e) = mounted.server.unmount() {
        log!("apkg: failed to unmount: {e}");
    }
    // workers exit once the kernel drops the connection; don't hang on it
    std::thread::sleep(Duration::from_millis(200));
    std::process::exit(0);
}

// ---- self update ------------------------------------------------------------

/// Every hour, compare our build date with the version `azusa.apkg.core`
/// points to; when it is newer and is a compatible build of this daemon,
/// install it over our executable and gracefully restart into it.
fn self_updater(core: &Path, exe: &Path, server: &Server, state_file: &Path) {
    let mut current = DATE_TAG.to_string();
    std::thread::sleep(Duration::from_secs(30));
    loop {
        match check_self_update(core, exe, &current) {
            Ok(Some(v)) => {
                log!("apkg: updated to version {v}, performing graceful restart");
                current = v;
                let e = server.graceful_exec(exe, state_file);
                log!("apkg: graceful restart failed: {e}; restart required");
            }
            Ok(None) => {}
            Err(e) => log!("apkg: update failed: {e}"),
        }
        std::thread::sleep(UPDATE_INTERVAL);
    }
}

/// Database update, then cache cleanup if enabled.
fn maintenance(db: &Db, cache_age: Duration) {
    if let Err(e) = db.update() {
        log!("apkgdb: update failed: {e}");
    }
    if cache_age.is_zero() {
        return;
    }
    match db.clean_cache(cache_age) {
        Ok(c) => log!(
            "apkgdb: cache cleanup: removed {} packages ({} KiB), kept {} ({} KiB)",
            c.removed,
            c.freed >> 10,
            c.kept,
            c.kept_bytes >> 10
        ),
        Err(e) => log!("apkgdb: cache cleanup failed: {e}"),
    }
}

fn check_self_update(core: &Path, exe: &Path, current: &str) -> std::io::Result<Option<String>> {
    // Resolve the link once (`realpath /pkg/main/azusa.apkg.core`): the
    // version and the binary both come from that exact package directory,
    // so a database update moving the link in between can't pair one
    // version's tag with another version's binary.
    let link = std::fs::read_link(core)?;
    let link = link.to_string_lossy().into_owned();
    let latest = link
        .strip_prefix("azusa.apkg.core.")
        .and_then(|v| v.split('.').next())
        .filter(|v| v.len() == 14 && v.bytes().all(|b| b.is_ascii_digit()))
        .filter(|_| !link.contains('/'))
        .ok_or_else(|| std::io::Error::other(format!("unexpected azusa.apkg.core link: {link}")))?
        .to_string();
    let pkg_dir = core.with_file_name(&link);
    match current.cmp(latest.as_str()) {
        std::cmp::Ordering::Equal => return Ok(None),
        std::cmp::Ordering::Greater => {
            // includes builds without a date tag ("unknown" > any date)
            return Ok(None);
        }
        std::cmp::Ordering::Less => {}
    }
    let candidate = std::fs::read(pkg_dir.join("apkg"))?;
    if !candidate
        .windows(SELF_UPDATE_MARKER.len())
        .any(|w| w == SELF_UPDATE_MARKER)
    {
        log!("apkg: azusa.apkg.core {latest} is not a compatible apkg build, not updating");
        return Ok(None);
    }
    log!("apkg: update to version {latest} required, copying...");
    let mut tmp = exe.as_os_str().to_owned();
    tmp.push(format!(".{latest}"));
    let tmp = PathBuf::from(tmp);
    let res = (|| {
        std::fs::write(&tmp, &candidate)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        std::fs::rename(&tmp, exe)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(Some(latest))
}

// ---- control socket --------------------------------------------------------

fn listen_ctrl(db: Db, port: u16) {
    let tcp = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            log!("ctrl: failed to create control socket on port {port}: {e}");
            return;
        }
    };
    log!("ctrl: control socket ready");
    {
        let db = db.clone();
        std::thread::Builder::new()
            .name("ctrl".into())
            .spawn(move || {
                for s in tcp.incoming().flatten() {
                    let db = db.clone();
                    std::thread::spawn(move || {
                        let _ = handle_http(&db, s);
                    });
                }
            })
            .expect("spawn ctrl");
    }
    match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(u) => {
            std::thread::Builder::new()
                .name("ctrl-udp".into())
                .spawn(move || {
                    let mut buf = [0u8; 1500];
                    while let Ok((n, addr)) = u.recv_from(&mut buf) {
                        if &buf[..n] == b"DISCOVER" {
                            let _ = u.send_to(format!("tcp/{port}").as_bytes(), addr);
                        }
                    }
                })
                .expect("spawn ctrl-udp");
        }
        Err(e) => log!("ctrl: failed to create udp listener: {e}"),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

fn handle_http(db: &Db, s: TcpStream) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    // drain headers
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
    }
    let mut parts = line.split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let (status, body) = if method != "GET" && method != "HEAD" {
        ("405 Method Not Allowed", "method not allowed\n".to_string())
    } else if path == "/" {
        (
            "200 OK",
            "apkg control channel\n\napkgdb: db related endpoints\n".to_string(),
        )
    } else if path == format!("/apkgdb/{}", db.name()) {
        db_status(db, query)
    } else {
        ("404 Not Found", "404 page not found\n".to_string())
    };
    let mut w = s;
    write!(
        w,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    if method != "HEAD" {
        w.write_all(body.as_bytes())?;
    }
    w.flush()
}

fn db_status(db: &Db, query: &str) -> (&'static str, String) {
    let sub = match query_param(query, "sub").filter(|s| !s.is_empty()) {
        Some(s) => match ArchOs::parse(s) {
            Some(ao) => match db.sub(ao) {
                Ok(sub) => sub,
                Err(e) => return ("500 Internal Server Error", format!("{e}\n")),
            },
            None => return ("400 Bad Request", "Bad value for sub\n".into()),
        },
        None => db.primary(),
    };
    if query_param(query, "action") == Some("list") {
        let mut out = String::new();
        for n in sub.list() {
            out.push_str(&n);
            out.push('\n');
        }
        return ("200 OK", out);
    }
    let ao = sub.archos();
    let mut out = format!(
        "APKGDB STATUS\n\nName: {}\nOS: {}\nArch: {}\nPrefix: {}\nVersion: {}\nChannel: {}\n",
        db.name(),
        ao.os,
        ao.arch,
        db.config().prefix,
        sub.version(),
        db.channel()
    );
    let subs: Vec<ArchOs> = db
        .subs()
        .into_iter()
        .filter(|s| *s != db.archos())
        .collect();
    if !subs.is_empty() {
        out.push_str("Sub databases:\n");
        for s in subs {
            out.push_str(&format!("  - {s}\n"));
        }
    }
    ("200 OK", out)
}
