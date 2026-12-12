//! `apkg` daemon: mounts the AzusaOS package database on `/pkg/<db>`
//! (or `~/pkg/<db>` for non-root users), keeps it updated, and answers on a
//! small HTTP control socket.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use apkg::__private::sys;
use apkg::fuse::{Handoff, Mount, MountOptions, Server};
use apkg::{ArchOs, Config, Db, log};
use oscall::fs::linux::MountFlags;
use oscall::process::unix::{Limit, Resource};

const UPDATE_INTERVAL: Duration = Duration::from_secs(3600);
/// Cached package files unused this long are deleted (hourly, and on
/// SIGHUP); a package's file is touched each time it is opened.
const DEFAULT_CACHE_AGE: Duration = Duration::from_secs(30 * 86400);
/// Packages unused this long are unloaded from memory (files are kept).
const UNLOAD_IDLE: Duration = Duration::from_secs(600);
/// How often idle packages are looked for.
const UNLOAD_INTERVAL: Duration = Duration::from_secs(60);
/// Missing blocks of loaded packages are downloaded once the filesystem
/// has been idle this long...
const FILL_AFTER_IDLE: Duration = Duration::from_secs(5);
/// ...this much at a time, checking for activity between steps.
const FILL_STEP: u64 = 1 << 20;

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
    /// Serve unsigned squashfs images from `<data>/unsigned`.
    load_unsigned: bool,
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
           -load_unsigned    serve unsigned squashfs images from <data>/unsigned (DANGEROUS)\n  \
           -cache_days <n>   hourly (and on SIGHUP), delete cached packages unused for\n  \
                             n days, fractions allowed; 0 keeps everything (default: 30)\n  \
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
        cache_age: DEFAULT_CACHE_AGE,
        load_unsigned: false,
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
            "load_unsigned" => o.load_unsigned = true,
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
    /// The overlay mounted over the FUSE mount, once it is.
    overlay: Arc<OnceLock<PathBuf>>,
    /// An overlay still to mount, once the FUSE server is serving.
    pending: Option<Overlay>,
}

/// An overlayfs to mount on `target`, over the FUSE mount on `lower`.
struct Overlay {
    target: PathBuf,
    lower: PathBuf,
    rw: PathBuf,
    work: PathBuf,
}

impl Overlay {
    /// Mount it. The FUSE server must already answer requests: mounting
    /// queries the lower layer (statfs), which fails while nothing serves.
    fn mount(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.target)?;
        let data = format!(
            "lowerdir={},upperdir={},workdir={}",
            self.lower.display(),
            self.rw.display(),
            self.work.display()
        );
        oscall::fs::linux::mount(
            "overlay",
            &*self.target.to_string_lossy(),
            "overlay",
            MountFlags::NO_ATIME,
            &data,
        )?;
        Ok(())
    }
}

/// Take over a mount handed over by a previous process (graceful restart).
fn adopt(db: &Db, h: &Handoff, base: &Path, name: &str) -> std::io::Result<Mounted> {
    let server = Server::adopt(db.clone(), h)?;
    // the overlay (if any) stays mounted across the exec
    let overlay = Arc::new(OnceLock::new());
    if h.mountpoint() == base.join(format!(".{name}-ro")) {
        let _ = overlay.set(base.join(name));
    }
    log!(
        "apkgfs: took over FUSE connection on {}",
        h.mountpoint().display()
    );
    Ok(Mounted {
        server,
        overlay,
        pending: None,
    })
}

fn mount(db: &Db, base: &Path, name: &str, root: bool) -> std::io::Result<Mounted> {
    let target = base.join(name);
    let rw = base.join(format!(".{name}-rw"));
    let mut fuse_point = target.clone();
    let mut overlay = None;
    if root && rw.is_dir() {
        let ro = base.join(format!(".{name}-ro"));
        let work = base.join(format!(".{name}-work"));
        // A daemon that died leaves its FUSE mount dead with the overlay on
        // top of it: detach that overlay before the FUSE mount is replaced
        // (Mount::new detaches the dead FUSE mount, then creates `ro`). This
        // comes before touching `ro`, which can't even be stat'ed while dead.
        if sys::is_dead_mount(&ro) && sys::mounts_at(&target).iter().any(|(t, _)| t == "overlay") {
            log!(
                "apkgfs: detaching the overlay on {} left by a previous daemon",
                target.display()
            );
            sys::detach(&target)?;
        }
        // a dead `ro` is replaced by Mount::new; otherwise make sure it exists
        let ro_ok = sys::is_dead_mount(&ro) || std::fs::create_dir_all(&ro).is_ok();
        if ro_ok && std::fs::create_dir_all(&work).is_ok() {
            fuse_point = ro;
            overlay = Some((rw, work));
        }
    }
    let m = Mount::new(&fuse_point, &MountOptions::default())?;
    let server = Server::new(db.clone(), m);
    let pending = overlay.map(|(rw, work)| Overlay {
        target: target.clone(),
        lower: fuse_point.clone(),
        rw,
        work,
    });
    if pending.is_none() {
        log!("apkgfs: filesystem mounted on {}", target.display());
    }
    Ok(Mounted {
        server,
        overlay: Arc::new(OnceLock::new()),
        pending,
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
    // 32-bit binaries this machine runs find their libraries in
    // ld.so.cache too
    if let Some(compat) = cfg.archos.compat() {
        let _ = std::fs::create_dir_all(&data);
        if apkg::fuse::can_run(compat, &data) {
            log!("apkg: this machine runs {compat} binaries: their libraries go in ld.so.cache");
            cfg.ldso_extra.push(compat);
        }
    }
    if let Some(p) = &opts.prefix {
        cfg.prefix = if p.ends_with('/') {
            p.clone()
        } else {
            format!("{p}/")
        };
    }
    cfg.channel = opts.channel.clone();
    if opts.load_unsigned {
        let dir = data.join("unsigned");
        let _ = std::fs::create_dir_all(&dir);
        log!(
            "WARNING! -load_unsigned has been ENABLED. This means that unsigned packages found in {} will be loaded if requested",
            dir.display()
        );
        cfg.unsigned = Some(dir);
    }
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
    let mut mounted = match mounted {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Mount fail: {e}");
            std::process::exit(1);
        }
    };

    // Set before we unmount on purpose: the workers stopping is then
    // expected. Otherwise the kernel dropped the connection (aborted
    // through /sys/fs/fuse/connections, or unmounted behind our back), and
    // a daemon with nothing to serve exits so its supervisor restarts it.
    let shutting_down = Arc::new(AtomicBool::new(false));
    let serve = {
        let srv = mounted.server.clone();
        let overlay = mounted.overlay.clone();
        let shutting_down = shutting_down.clone();
        let threads = opts.threads;
        std::thread::Builder::new()
            .name("fuse".into())
            .spawn(move || {
                srv.run(threads);
                if !shutting_down.load(Ordering::SeqCst) {
                    log!("apkgfs: FUSE connection lost, exiting");
                    teardown(overlay.get().map(PathBuf::as_path), &srv);
                    std::process::exit(1);
                }
            })
            .expect("spawn fuse")
    };
    // the overlay goes on once the FUSE server answers
    if let Some(ov) = mounted.pending.take() {
        if let Err(e) = ov.mount() {
            eprintln!("Mount fail: overlay on {}: {e}", ov.target.display());
            shutting_down.store(true, Ordering::SeqCst);
            teardown(None, &mounted.server);
            std::process::exit(1);
        }
        let _ = mounted.overlay.set(ov.target.clone());
        log!("apkgfs: filesystem mounted on {}", ov.target.display());
    }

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

    // memory: unload idle packages, always (their cache files stay)
    {
        let db = db.clone();
        std::thread::Builder::new()
            .name("unloader".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(UNLOAD_INTERVAL);
                    let n = db.unload_idle(UNLOAD_IDLE);
                    if n > 0 {
                        log!("apkgdb: unloaded {n} idle packages from memory");
                    }
                }
            })
            .expect("spawn unloader");
    }

    // background download: fill in recently used packages while idle
    {
        let db = db.clone();
        let srv = mounted.server.clone();
        std::thread::Builder::new()
            .name("filler".into())
            .spawn(move || background_fill(&db, &srv))
            .expect("spawn filler");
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
    shutting_down.store(true, Ordering::SeqCst);
    teardown(mounted.overlay.get().map(PathBuf::as_path), &mounted.server);
    // workers exit once the kernel drops the connection; don't hang on it
    std::thread::sleep(Duration::from_millis(200));
    std::process::exit(0);
}

/// Download the missing blocks of recently used packages, a step at a time,
/// whenever the filesystem has been idle for [`FILL_AFTER_IDLE`].
fn background_fill(db: &Db, srv: &Server) {
    loop {
        if srv.idle_time() < FILL_AFTER_IDLE {
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        match db.fill_step(FILL_STEP) {
            Ok(Some(_)) => {}
            // every loaded package is complete
            Ok(None) => std::thread::sleep(FILL_AFTER_IDLE),
            Err(e) => {
                log!("apkgdb: background download failed: {e}");
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

/// Detach the overlay (if any), then the FUSE mount.
fn teardown(overlay: Option<&Path>, server: &Server) {
    if let Some(ov) = overlay
        && let Err(e) = sys::detach(ov)
    {
        log!("apkg: failed to unmount overlay: {e}");
    }
    if let Err(e) = server.unmount() {
        log!("apkg: failed to unmount: {e}");
    }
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
    match db.update() {
        Ok(_) => {}
        // What the cleanup deletes could not be downloaded again: keep
        // everything until the repository is back.
        Err(e) if e.is_unreachable() => {
            log!(
                "apkgdb: update failed: {e}; no cache cleanup while the repository is unreachable"
            );
            return;
        }
        Err(e) => log!("apkgdb: update failed: {e}"),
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
    // `bin/apkg` in current packages; `apkg` at the root in the Go layout
    // (which Go daemons read: packages should carry both)
    let path = ["bin/apkg", "apkg"]
        .iter()
        .map(|p| pkg_dir.join(p))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no bin/apkg or apkg in {}", pkg_dir.display()),
            )
        })?;
    let candidate = std::fs::read(&path)?;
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
        // A binary that doesn't run here would take the mount down with it
        // after the exec; one whose date tag differs from its package's
        // would reinstall itself every hour. Try it first.
        let reported = run_version(&tmp)?;
        if !reported.contains(&format!("({latest})")) {
            return Err(std::io::Error::other(format!(
                "azusa.apkg.core {latest} reports {reported:?}, not installing it"
            )));
        }
        std::fs::rename(&tmp, exe)
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(Some(latest))
}

/// Run `bin -version` and return the first line it prints. Fails if it
/// doesn't exit successfully within 10 seconds.
fn run_version(bin: &Path) -> std::io::Result<String> {
    use std::process::{Command, Stdio};
    // Another thread forking while `bin` was being written holds a copy of
    // its write descriptor until that child execs: exec then fails with
    // ETXTBSY for a moment.
    let mut tries = 0;
    let mut child = loop {
        match Command::new(bin)
            .arg("-version")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 40 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            r => break r?,
        }
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break s;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::other(format!(
                "{} -version did not exit in time",
                bin.display()
            )));
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut out = String::new();
    if let Some(mut s) = child.stdout.take() {
        use std::io::Read;
        let _ = s.read_to_string(&mut out);
    }
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "{} -version failed ({status})",
            bin.display()
        )));
    }
    Ok(out.lines().next().unwrap_or("").trim().to_string())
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
        // unsigned images first, as the Go daemon listed them
        if sub.archos() == db.archos() {
            for n in db.list_unsigned() {
                out.push_str(&n);
                out.push('\n');
            }
        }
        for n in sub.list() {
            out.push_str(&n);
            out.push('\n');
        }
        return ("200 OK", out);
    }
    let ao = sub.archos();
    let mut out = format!(
        "APKGDB STATUS\n\nName: {}\nOS: {}\nArch: {}\nPrefix: {}\nVersion: {}\nChannel: {}\nDaemon: apkg {} ({DATE_TAG})\n",
        db.name(),
        ao.os,
        ao.arch,
        db.config().prefix,
        sub.version(),
        db.channel(),
        apkg::VERSION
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A `/pkg/main` with an `azusa.apkg.core` link to a package whose
    /// `apkg` is a script printing `reports`.
    fn fake_core(name: &str, version: &str, reports: &str, marker: bool) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("apkg-selfupdate-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let main = dir.join("main");
        let pkg = format!("azusa.apkg.core.{version}.linux.amd64");
        std::fs::create_dir_all(main.join(&pkg)).unwrap();
        let marker = if marker {
            String::from_utf8_lossy(SELF_UPDATE_MARKER).into_owned()
        } else {
            String::new()
        };
        let script = format!("#!/bin/sh\n# {marker}\necho '{reports}'\n");
        let bin = main.join(&pkg).join("apkg");
        std::fs::write(&bin, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink(&pkg, main.join("azusa.apkg.core")).unwrap();
        let exe = dir.join("installed-apkg");
        std::fs::write(&exe, "old").unwrap();
        (main.join("azusa.apkg.core"), exe)
    }

    fn leftovers(exe: &Path) -> usize {
        std::fs::read_dir(exe.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("installed-apkg.")
            })
            .count()
    }

    #[test]
    fn installs_a_candidate_reporting_its_package_date() {
        let (core, exe) = fake_core("ok", "20990101000000", "apkg 9.9.9 (20990101000000)", true);
        let r = check_self_update(&core, &exe, "20261209000000").unwrap();
        assert_eq!(r.as_deref(), Some("20990101000000"));
        assert!(
            std::fs::read_to_string(&exe)
                .unwrap()
                .contains("20990101000000")
        );
        assert_eq!(leftovers(&exe), 0);
    }

    #[test]
    fn finds_the_binary_in_bin_as_packaged_now() {
        let (core, exe) = fake_core("bin", "20990101000000", "apkg 9.9.9 (20990101000000)", true);
        let pkg = core.with_file_name("azusa.apkg.core.20990101000000.linux.amd64");
        std::fs::create_dir(pkg.join("bin")).unwrap();
        std::fs::rename(pkg.join("apkg"), pkg.join("bin/apkg")).unwrap();
        let r = check_self_update(&core, &exe, "20261209000000").unwrap();
        assert_eq!(r.as_deref(), Some("20990101000000"));
        assert!(
            std::fs::read_to_string(&exe)
                .unwrap()
                .contains("20990101000000")
        );
        // neither: an error, nothing installed
        std::fs::remove_file(pkg.join("bin/apkg")).unwrap();
        std::fs::write(&exe, "old").unwrap();
        assert!(check_self_update(&core, &exe, "20261209000000").is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    }

    #[test]
    fn refuses_a_candidate_whose_date_differs() {
        // would otherwise reinstall itself every hour
        let (core, exe) = fake_core(
            "mismatch",
            "20990101000000",
            "apkg 9.9.9 (20980101000000)",
            true,
        );
        assert!(check_self_update(&core, &exe, "20261209000000").is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        assert_eq!(leftovers(&exe), 0);
    }

    #[test]
    fn refuses_a_candidate_that_does_not_run() {
        let (core, exe) = fake_core("broken", "20990101000000", "x", true);
        let bin = core
            .with_file_name("azusa.apkg.core.20990101000000.linux.amd64")
            .join("apkg");
        let marker = String::from_utf8_lossy(SELF_UPDATE_MARKER).into_owned();
        std::fs::write(&bin, format!("#!/bin/sh\n# {marker}\nexit 3\n")).unwrap();
        assert!(check_self_update(&core, &exe, "20261209000000").is_err());
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
        assert_eq!(leftovers(&exe), 0);
    }

    #[test]
    fn ignores_foreign_and_older_builds() {
        let (core, exe) = fake_core("foreign", "20990101000000", "apkg (20990101000000)", false);
        assert_eq!(
            check_self_update(&core, &exe, "20261209000000").unwrap(),
            None
        );
        let (core, exe) = fake_core("older", "20200101000000", "apkg (20200101000000)", true);
        assert_eq!(
            check_self_update(&core, &exe, "20261209000000").unwrap(),
            None
        );
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), "old");
    }
}
