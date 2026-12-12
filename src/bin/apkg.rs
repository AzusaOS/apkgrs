//! `apkg` daemon: mounts the AzusaOS package database on `/pkg/<db>`
//! (or `~/pkg/<db>` for non-root users), keeps it updated, and answers on a
//! small HTTP control socket.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use apkg::__private::sys;
use apkg::fuse::{Handoff, Mount, MountOptions, Server};
use apkg::{ArchOs, Config, Db, SubDb, log};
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
    /// Most disk space for the package cache, in bytes (0: no bound).
    cache_max: u64,
    /// Memory budget for open packages' caches, process-wide (0: default).
    cache_mem: u64,
    /// Least free space on the cache's filesystem, in percent (0: none).
    min_free: u8,
    /// Cap on what `min_free` asks for, in bytes (0: none).
    min_free_max: u64,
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
           -threads <n>      FUSE worker threads kept running (default: 8); more are\n  \
                             started while all are busy, up to max(64, n)\n  \
           -channel <name>   release channel for version pins (default: stable;\n  \
                             \"latest\" ignores pins)\n  \
           -no_ctrl          do not open the control socket\n  \
           -no_self_update   do not install newer apkg builds from azusa.apkg.core\n  \
           -load_unsigned    serve unsigned squashfs images from <data>/unsigned (DANGEROUS)\n  \
           -cache_days <n>   hourly (and on SIGHUP), delete cached packages unused for\n  \
                             n days, fractions allowed; 0 keeps everything (default: 30)\n  \
           -cache_mem <size> memory for open packages' caches (decompressed blocks,\n  \
                             listings, hash tables), process-wide (default: 256M);\n  \
                             past it the least recently used give theirs back\n  \
           -cache_max <size> evict least recently used cached packages when the cache\n  \
                             takes more than <size> bytes (K, M, G, T suffixes; default:\n  \
                             0, no bound)\n  \
           -min_free <pct>   evict them when free space on the cache's filesystem drops\n  \
                             below <pct> percent, capped by -min_free_max (default: 10;\n  \
                             0: never)\n  \
           -min_free_max <size>\n  \
                             at most this much free space is asked for (default: 2G;\n  \
                             0: no cap): min(10%, 2G) by default\n  \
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
        cache_max: 0,
        cache_mem: 0,
        min_free: 10,
        min_free_max: 2 << 30,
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
            "cache_max" => o.cache_max = parse_size(&val()).unwrap_or_else(|| usage()),
            "cache_mem" => {
                o.cache_mem = parse_size(&val())
                    .filter(|&n| n > 0)
                    .unwrap_or_else(|| usage())
            }
            "min_free_max" => o.min_free_max = parse_size(&val()).unwrap_or_else(|| usage()),
            "min_free" => {
                o.min_free = val()
                    .parse::<u8>()
                    .ok()
                    .filter(|p| *p <= 100)
                    .unwrap_or_else(|| usage())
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

/// A size in bytes, with an optional K, M, G or T suffix (powers of 1024).
fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, shift) = match s.char_indices().last()? {
        (i, 'K' | 'k') => (&s[..i], 10),
        (i, 'M' | 'm') => (&s[..i], 20),
        (i, 'G' | 'g') => (&s[..i], 30),
        (i, 'T' | 't') => (&s[..i], 40),
        _ => (s, 0),
    };
    num.trim().parse::<u64>().ok()?.checked_mul(1 << shift)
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

    if opts.cache_mem > 0 {
        apkg::set_cache_budget(opts.cache_mem);
    }
    let mut cfg = Config::new(&opts.db, &data);
    cfg.cache_max = opts.cache_max;
    cfg.cache_min_free = opts.min_free;
    cfg.cache_min_free_max = opts.min_free_max;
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

    // disk: keep the cache within -cache_max / -min_free, at start and as
    // downloads add data (hourly too, in maintenance)
    if opts.cache_max > 0 || opts.min_free > 0 {
        let db = db.clone();
        let step = if opts.cache_max > 0 {
            (opts.cache_max / 16).clamp(1 << 20, 256 << 20)
        } else {
            256 << 20
        };
        std::thread::Builder::new()
            .name("cache-bound".into())
            .spawn(move || {
                let mut last = db.downloaded_bytes();
                trim_cache(&db);
                loop {
                    std::thread::sleep(Duration::from_secs(5));
                    let now = db.downloaded_bytes();
                    if now.saturating_sub(last) >= step {
                        last = now;
                        trim_cache(&db);
                    }
                }
            })
            .expect("spawn cache-bound");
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
/// Apply the cache's size bounds (see `Db::trim_cache`).
fn trim_cache(db: &Db) {
    if let Err(e) = db.trim_cache() {
        log!("apkgdb: cache trim failed: {e}");
    }
}

fn maintenance(db: &Db, cache_age: Duration) {
    // a hard bound: applies even while the repository is unreachable
    trim_cache(db);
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
//
// The socket listens on every interface, so anything on the network can
// reach it. Every resource a caller can make the daemon spend is bounded:
// threads and connections (`max_conns`), memory per request (`max_head`),
// time per connection (`head_deadline`, `write_deadline`), UDP replies (a
// token bucket), CPU for package lists (cached), and database downloads
// triggered by `?sub=` (one attempt per platform per `SUB_RETRY`).

/// Limits of the TCP side of the control socket.
#[derive(Clone, Copy, Debug)]
struct CtrlLimits {
    /// Connections served at once; more are answered 503 and closed
    /// without spawning a thread.
    max_conns: usize,
    /// Longest request line, and longest header line, in bytes.
    max_line: usize,
    /// Most header lines.
    max_headers: usize,
    /// Largest request head (request line and headers), in bytes.
    max_head: usize,
    /// Time allowed to receive the whole request head.
    head_deadline: Duration,
    /// Time allowed to send the whole response.
    write_deadline: Duration,
}

const CTRL_LIMITS: CtrlLimits = CtrlLimits {
    max_conns: 32,
    max_line: 8 << 10,
    max_headers: 64,
    max_head: 16 << 10,
    head_deadline: Duration::from_secs(10),
    write_deadline: Duration::from_secs(30),
};

/// `DISCOVER` replies per second, on average, all senders together...
const DISCOVER_RATE: f64 = 50.0;
/// ...and how many may be sent in a burst.
const DISCOVER_BURST: f64 = 100.0;

/// A platform whose database is not loaded is loaded through `?sub=` at
/// most once per this long, so the socket cannot be used to make the
/// daemon send requests to the repository over and over.
const SUB_RETRY: Duration = Duration::from_secs(600);

/// Sent to connections over `max_conns`.
const BUSY_RESPONSE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 5\r\nConnection: close\r\n\r\nbusy\n";

/// Answers a request: `(method, target)` to `(status, body)`.
type Handler = dyn Fn(&str, &str) -> (&'static str, String) + Send + Sync;

fn listen_ctrl(db: Db, port: u16) {
    let tcp = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            log!("ctrl: failed to create control socket on port {port}: {e}");
            return;
        }
    };
    log!("ctrl: control socket ready");
    let ctrl = Ctrl::new(db);
    let handler: Arc<Handler> = Arc::new(move |method, target| ctrl.route(method, target));
    std::thread::Builder::new()
        .name("ctrl".into())
        .spawn(move || serve_tcp(tcp, CTRL_LIMITS, Arc::default(), handler))
        .expect("spawn ctrl");
    match UdpSocket::bind(("0.0.0.0", port)) {
        Ok(u) => {
            std::thread::Builder::new()
                .name("ctrl-udp".into())
                .spawn(move || serve_udp(u, port))
                .expect("spawn ctrl-udp");
        }
        Err(e) => log!("ctrl: failed to create udp listener: {e}"),
    }
}

/// Answers `DISCOVER` datagrams with `tcp/<port>`, at most
/// [`DISCOVER_RATE`] per second overall; anything else is ignored. The
/// limit keeps the socket from being used to flood a spoofed source.
fn serve_udp(u: UdpSocket, port: u16) {
    let reply = format!("tcp/{port}");
    let mut bucket = TokenBucket::new(DISCOVER_BURST, Instant::now());
    let mut buf = [0u8; 64];
    loop {
        let (n, addr) = match u.recv_from(&mut buf) {
            Ok(r) => r,
            Err(_) => {
                // transient (e.g. a reported ICMP error): do not spin
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        // a longer datagram is truncated to `buf`: `n` is then 64, not 8
        if &buf[..n] != b"DISCOVER" {
            continue;
        }
        if bucket.take(Instant::now(), DISCOVER_RATE, DISCOVER_BURST) {
            let _ = u.send_to(reply.as_bytes(), addr);
        }
    }
}

/// Token bucket: `rate` tokens per second, holding at most `burst`.
#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(burst: f64, now: Instant) -> TokenBucket {
        TokenBucket {
            tokens: burst,
            last: now,
        }
    }

    /// Takes a token if there is one at time `now`.
    fn take(&mut self, now: Instant, rate: f64, burst: f64) -> bool {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * rate).min(burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Accepts connections on `tcp` forever, one thread each, at most
/// `lim.max_conns` at once (`active` counts them).
fn serve_tcp(tcp: TcpListener, lim: CtrlLimits, active: Arc<AtomicUsize>, handler: Arc<Handler>) {
    for s in tcp.incoming() {
        let s = match s {
            Ok(s) => s,
            Err(_) => {
                // out of file descriptors and the like: let it clear
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
        };
        if active.fetch_add(1, Ordering::SeqCst) >= lim.max_conns {
            active.fetch_sub(1, Ordering::SeqCst);
            reject_busy(s);
            continue;
        }
        let slot = ConnSlot(active.clone());
        let handler = handler.clone();
        // on failure the closure, and so the slot, is dropped
        let _ = std::thread::Builder::new()
            .name("ctrl-conn".into())
            .spawn(move || {
                let _slot = slot;
                handle_conn(s, &lim, &*handler);
            });
    }
}

/// Holds one of the `max_conns` places until dropped.
struct ConnSlot(Arc<AtomicUsize>);

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Answers 503 without blocking the accepting thread, and closes.
fn reject_busy(mut s: TcpStream) {
    if s.set_nonblocking(true).is_ok() {
        // discard what has already arrived: closing with unread data
        // resets the connection, which can lose the answer
        let _ = s.read(&mut [0u8; 4096]);
        let _ = s.write(BUSY_RESPONSE);
        let _ = s.shutdown(std::net::Shutdown::Write);
    }
}

/// Why a request head was not read.
#[derive(Debug, PartialEq, Eq)]
enum Reject {
    /// Request line longer than `max_line`.
    LineTooLong,
    /// More than `max_headers` header lines, a header line longer than
    /// `max_line`, or a head larger than `max_head`.
    HeadTooLarge,
    /// `head_deadline` passed.
    Timeout,
    /// Closed (or failed) before sending anything.
    Closed,
}

impl Reject {
    /// Response to send, if any.
    fn response(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Reject::LineTooLong => Some(("400 Bad Request", "request line too long\n")),
            Reject::HeadTooLarge => Some((
                "431 Request Header Fields Too Large",
                "request header fields too large\n",
            )),
            Reject::Timeout => Some(("408 Request Timeout", "request timeout\n")),
            Reject::Closed => None,
        }
    }
}

/// A stream whose reads can be given a timeout.
trait TimedRead: Read {
    fn set_read_timeout(&self, d: Duration) -> std::io::Result<()>;
}

impl TimedRead for TcpStream {
    fn set_read_timeout(&self, d: Duration) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, Some(d))
    }
}

/// Reads a request head (up to the empty line ending it) and returns its
/// request line. Never holds more than `lim.max_head` bytes, and gives up
/// at `deadline`, however slowly the bytes come. A head cut short by the
/// end of the stream is served as far as it goes, as before these limits.
fn read_head(
    s: &mut impl TimedRead,
    lim: &CtrlLimits,
    deadline: Instant,
) -> Result<String, Reject> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024.min(lim.max_head));
    let mut chunk = [0u8; 1024];
    let mut line_start = 0;
    let mut request: Option<String> = None;
    let mut headers = 0;
    loop {
        // complete lines received so far
        while let Some(i) = buf[line_start..].iter().position(|&b| b == b'\n') {
            let end = line_start + i;
            let mut line = &buf[line_start..end];
            if let [rest @ .., b'\r'] = line {
                line = rest;
            }
            line_start = end + 1;
            if line.len() > lim.max_line {
                return Err(match request {
                    None => Reject::LineTooLong,
                    Some(_) => Reject::HeadTooLarge,
                });
            }
            match &request {
                None => request = Some(String::from_utf8_lossy(line).into_owned()),
                Some(_) if line.is_empty() => return Ok(request.unwrap_or_default()),
                Some(_) => {
                    headers += 1;
                    if headers > lim.max_headers {
                        return Err(Reject::HeadTooLarge);
                    }
                }
            }
        }
        // the line still incomplete
        if buf.len() - line_start > lim.max_line {
            return Err(match request {
                None => Reject::LineTooLong,
                Some(_) => Reject::HeadTooLarge,
            });
        }
        if buf.len() >= lim.max_head {
            return Err(Reject::HeadTooLarge);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Reject::Timeout);
        }
        if s.set_read_timeout(left).is_err() {
            return Err(Reject::Closed);
        }
        let want = chunk.len().min(lim.max_head - buf.len());
        match s.read(&mut chunk[..want]) {
            Ok(0) => {
                return match request {
                    Some(r) => Ok(r),
                    None if buf.is_empty() => Err(Reject::Closed),
                    None => Ok(String::from_utf8_lossy(&buf).into_owned()),
                };
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(Reject::Timeout);
            }
            Err(_) => return Err(Reject::Closed),
        }
    }
}

/// Writes all of `data` before `deadline`, however slowly the peer reads.
fn write_all_by(s: &mut TcpStream, mut data: &[u8], deadline: Instant) -> std::io::Result<()> {
    while !data.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        s.set_write_timeout(Some(left))?;
        match s.write(data) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Serves one request on `s` and closes it.
fn handle_conn(mut s: TcpStream, lim: &CtrlLimits, handler: &Handler) {
    let deadline = Instant::now() + lim.head_deadline;
    let (status, body, head_only) = match read_head(&mut s, lim, deadline) {
        Ok(line) => {
            let mut parts = line.split_whitespace();
            let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or("/"));
            let (status, body) = handler(method, target);
            (status, body, method == "HEAD")
        }
        Err(r) => match r.response() {
            Some((status, body)) => (status, body.to_string(), false),
            None => return,
        },
    };
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    if !head_only {
        out.extend_from_slice(body.as_bytes());
    }
    if write_all_by(&mut s, &out, Instant::now() + lim.write_deadline).is_ok() {
        let _ = s.shutdown(std::net::Shutdown::Write);
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (k == key).then_some(v)
    })
}

/// State of the control socket's HTTP endpoints.
struct Ctrl {
    db: Db,
    /// Rendered `?action=list` bodies, by platform (a bounded set).
    lists: Mutex<HashMap<ArchOs, ListEntry>>,
    /// When each platform not loaded was last loaded through `?sub=`.
    sub_attempts: Mutex<Throttle<ArchOs>>,
}

/// A rendered package list, and what it was rendered from.
struct ListEntry {
    version: String,
    unsigned: Vec<String>,
    body: String,
}

/// Allows an action on a key at most once per `every`.
struct Throttle<K> {
    every: Duration,
    last: HashMap<K, Instant>,
}

impl<K: std::hash::Hash + Eq> Throttle<K> {
    fn new(every: Duration) -> Throttle<K> {
        Throttle {
            every,
            last: HashMap::new(),
        }
    }

    /// Whether `key` may be tried at `now`; if so, the try is recorded.
    fn try_now(&mut self, key: K, now: Instant) -> bool {
        match self.last.get(&key) {
            Some(t) if now.saturating_duration_since(*t) < self.every => false,
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Ctrl {
    fn new(db: Db) -> Ctrl {
        Ctrl {
            db,
            lists: Mutex::default(),
            sub_attempts: Mutex::new(Throttle::new(SUB_RETRY)),
        }
    }

    /// Response to `method target`.
    fn route(&self, method: &str, target: &str) -> (&'static str, String) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if method != "GET" && method != "HEAD" {
            ("405 Method Not Allowed", "method not allowed\n".to_string())
        } else if path == "/" {
            (
                "200 OK",
                "apkg control channel\n\napkgdb: db related endpoints\n".to_string(),
            )
        } else if path.strip_prefix("/apkgdb/") == Some(self.db.name()) {
            self.db_status(query)
        } else {
            ("404 Not Found", "404 page not found\n".to_string())
        }
    }

    /// Database of platform `ao`. One not loaded yet is loaded (which may
    /// download it) at most once per [`SUB_RETRY`] from here.
    fn sub(&self, ao: ArchOs) -> Result<Arc<SubDb>, (&'static str, String)> {
        let loaded = self.db.subs().contains(&ao);
        if !loaded && !lock(&self.sub_attempts).try_now(ao, Instant::now()) {
            return Err((
                "503 Service Unavailable",
                format!("{ao} database not loaded, try again later\n"),
            ));
        }
        self.db
            .sub(ao)
            .map_err(|e| ("500 Internal Server Error", format!("{e}\n")))
    }

    fn db_status(&self, query: &str) -> (&'static str, String) {
        let db = &self.db;
        let sub = match query_param(query, "sub").filter(|s| !s.is_empty()) {
            Some(s) => match ArchOs::parse(s) {
                Some(ao) => match self.sub(ao) {
                    Ok(sub) => sub,
                    Err(r) => return r,
                },
                None => return ("400 Bad Request", "Bad value for sub\n".into()),
            },
            None => db.primary(),
        };
        if query_param(query, "action") == Some("list") {
            return ("200 OK", self.list(&sub));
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

    /// The `?action=list` body of `sub`: rendered again only when its
    /// database version or the unsigned images changed.
    fn list(&self, sub: &SubDb) -> String {
        let ao = sub.archos();
        // the version is read before the list: a list newer than its
        // recorded version is only rendered once more
        let version = sub.version();
        let unsigned = if ao == self.db.archos() {
            self.db.list_unsigned()
        } else {
            Vec::new()
        };
        // held while rendering, so that concurrent misses render once
        let mut lists = lock(&self.lists);
        if let Some(e) = lists.get(&ao)
            && e.version == version
            && e.unsigned == unsigned
        {
            return e.body.clone();
        }
        let body = render_list(&unsigned, &sub.list());
        lists.insert(
            ao,
            ListEntry {
                version,
                unsigned,
                body: body.clone(),
            },
        );
        body
    }
}

/// One name per line: unsigned images first, as the Go daemon listed them.
fn render_list(unsigned: &[String], names: &[String]) -> String {
    let mut out = String::new();
    for n in unsigned.iter().chain(names) {
        out.push_str(n);
        out.push('\n');
    }
    out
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
    fn sizes() {
        assert_eq!(parse_size("1234"), Some(1234));
        assert_eq!(parse_size("10K"), Some(10 << 10));
        assert_eq!(parse_size("50G"), Some(50 << 30));
        assert_eq!(parse_size("2t"), Some(2 << 40));
        assert_eq!(parse_size("1x"), None);
        assert_eq!(parse_size("G"), None);
        assert_eq!(parse_size("99999999999T"), None);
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

    // ---- control socket ----

    fn test_limits() -> CtrlLimits {
        CtrlLimits {
            max_conns: 2,
            max_line: 100,
            max_headers: 4,
            max_head: 300,
            head_deadline: Duration::from_millis(300),
            write_deadline: Duration::from_secs(5),
        }
    }

    /// Endless stream of `byte`, counting what was read.
    struct Endless {
        byte: u8,
        read: usize,
    }

    impl Read for Endless {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            buf.fill(self.byte);
            self.read += buf.len();
            Ok(buf.len())
        }
    }

    impl TimedRead for Endless {
        fn set_read_timeout(&self, _: Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl TimedRead for std::io::Cursor<Vec<u8>> {
        fn set_read_timeout(&self, _: Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn head(s: &str) -> Result<String, Reject> {
        let lim = test_limits();
        let mut c = std::io::Cursor::new(s.as_bytes().to_vec());
        read_head(&mut c, &lim, Instant::now() + lim.head_deadline)
    }

    fn far() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn oversize_request_line_is_rejected_after_a_bounded_read() {
        let lim = test_limits();
        let mut r = Endless {
            byte: b'A',
            read: 0,
        };
        assert_eq!(read_head(&mut r, &lim, far()), Err(Reject::LineTooLong));
        assert!(r.read <= lim.max_head, "read {} bytes", r.read);
        // with the production limits too
        let mut r = Endless {
            byte: b'A',
            read: 0,
        };
        assert_eq!(
            read_head(&mut r, &CTRL_LIMITS, far()),
            Err(Reject::LineTooLong)
        );
        assert!(r.read <= CTRL_LIMITS.max_head);
        // an endless header line
        let mut c = std::io::Cursor::new(b"GET / HTTP/1.1\r\n".to_vec());
        c.get_mut().extend(std::iter::repeat_n(b'h', 1000));
        assert_eq!(read_head(&mut c, &lim, far()), Err(Reject::HeadTooLarge));
        // a run of newlines is an empty request line, then the end of
        // the head: answered (404) without reading on
        let mut r = Endless {
            byte: b'\n',
            read: 0,
        };
        assert_eq!(read_head(&mut r, &lim, far()), Ok(String::new()));
        assert!(r.read <= lim.max_head);
    }

    #[test]
    fn header_count_and_head_size_are_limited() {
        let req = "GET /apkgdb/main?action=list HTTP/1.1\r\n";
        let h = |n: usize| (0..n).map(|i| format!("H{i}: v\r\n")).collect::<String>();
        assert_eq!(
            head(&format!("{req}{}\r\n", h(4))),
            Ok("GET /apkgdb/main?action=list HTTP/1.1".into())
        );
        assert_eq!(
            head(&format!("{req}{}\r\n", h(5))),
            Err(Reject::HeadTooLarge)
        );
        // few lines, each within max_line, but too large together
        let long = format!("X: {}\r\n", "v".repeat(90));
        assert_eq!(
            head(&format!("{req}{long}{long}{long}\r\n")),
            Err(Reject::HeadTooLarge)
        );
        // bare LF line ends, and a head cut short, are served as before
        assert_eq!(
            head("GET / HTTP/1.0\nA: b\n\n"),
            Ok("GET / HTTP/1.0".into())
        );
        assert_eq!(head("GET / HTTP/1.0\r\n"), Ok("GET / HTTP/1.0".into()));
        assert_eq!(head("GET /"), Ok("GET /".into()));
        assert_eq!(head(""), Err(Reject::Closed));
    }

    #[test]
    fn slow_client_hits_the_overall_deadline() {
        let lim = test_limits();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let client = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut c = TcpStream::connect(addr).unwrap();
                // one byte every 50 ms: each read is well within the
                // deadline, the head never is
                for b in b"GET / HTTP/1.1\r\nX-Slow: ".iter().cycle() {
                    if stop.load(Ordering::SeqCst) || c.write_all(&[*b]).is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                let mut out = String::new();
                let _ = c.read_to_string(&mut out);
                out
            })
        };
        let (s, _) = l.accept().unwrap();
        let t = Instant::now();
        handle_conn(s, &lim, &|_: &str, _: &str| ("200 OK", "ok\n".to_string()));
        let took = t.elapsed();
        stop.store(true, Ordering::SeqCst);
        assert!(took >= lim.head_deadline, "{took:?}");
        assert!(took < lim.head_deadline * 3, "{took:?}");
        let out = client.join().unwrap();
        assert!(out.starts_with("HTTP/1.1 408 "), "{out:?}");
    }

    fn get(addr: std::net::SocketAddr, req: &str) -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(req.as_bytes()).unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        out
    }

    fn wait_for(what: impl Fn() -> bool) {
        let t = Instant::now();
        while !what() {
            assert!(t.elapsed() < Duration::from_secs(5), "timed out");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn connections_over_the_cap_are_turned_away() {
        let lim = CtrlLimits {
            head_deadline: Duration::from_secs(5),
            ..test_limits()
        };
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let active = Arc::new(AtomicUsize::new(0));
        let handler: Arc<Handler> = Arc::new(|m: &str, t: &str| ("200 OK", format!("{m} {t}\n")));
        {
            let active = active.clone();
            std::thread::spawn(move || serve_tcp(l, lim, active, handler));
        }
        let ok = get(addr, "HEAD /x HTTP/1.1\r\n\r\n");
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok:?}");
        assert!(ok.contains("Content-Length: 8\r\n") && ok.ends_with("\r\n\r\n"));
        wait_for(|| active.load(Ordering::SeqCst) == 0);
        // two idle connections take every place
        let idle: Vec<TcpStream> = (0..2).map(|_| TcpStream::connect(addr).unwrap()).collect();
        wait_for(|| active.load(Ordering::SeqCst) == 2);
        // (the 503 may be lost to a reset when a request is already
        // waiting unread, so this caller sends nothing)
        let busy = get(addr, "");
        assert_eq!(busy.as_bytes(), BUSY_RESPONSE);
        assert_eq!(active.load(Ordering::SeqCst), 2);
        drop(idle);
        wait_for(|| active.load(Ordering::SeqCst) == 0);
        let ok = get(addr, "GET /x HTTP/1.1\r\n\r\n");
        assert!(ok.ends_with("\r\n\r\nGET /x\n"), "{ok:?}");
    }

    #[test]
    fn discover_replies_are_rate_limited() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(100.0, t0);
        // a burst of 100, then nothing at the same instant
        assert_eq!((0..1000).filter(|_| b.take(t0, 50.0, 100.0)).count(), 100);
        // 50 per second after that, however many are asked for
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!((0..1000).filter(|_| b.take(t1, 50.0, 100.0)).count(), 50);
        let t2 = t1 + Duration::from_millis(100);
        assert_eq!((0..1000).filter(|_| b.take(t2, 50.0, 100.0)).count(), 5);
        // an idle hour refills only up to the burst
        let t3 = t2 + Duration::from_secs(3600);
        assert_eq!((0..1000).filter(|_| b.take(t3, 50.0, 100.0)).count(), 100);
        // time going backwards gives nothing
        assert!(!b.take(t0, 50.0, 100.0));
    }

    #[test]
    fn sub_loads_are_throttled_per_platform() {
        let t0 = Instant::now();
        let mut t = Throttle::new(Duration::from_secs(600));
        assert!(t.try_now(1, t0));
        assert!(!t.try_now(1, t0 + Duration::from_secs(599)));
        assert!(t.try_now(2, t0 + Duration::from_secs(1)));
        assert!(t.try_now(1, t0 + Duration::from_secs(600)));
        assert!(!t.try_now(1, t0 + Duration::from_secs(601)));
    }

    /// A minimal squashfs image at `path`.
    fn squashfs(path: &Path) {
        use fstool::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};
        let mut dev = fstool::block::FileBackend::create(path, 1 << 20).unwrap();
        let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
        let dir = EntryMeta {
            mode: 0o755,
            ..EntryMeta::default()
        };
        sq.create_dir(&mut dev, "/bin", dir, Vec::new()).unwrap();
        sq.flush(&mut dev).unwrap();
    }

    /// An offline database serving the unsigned images in `<dir>/unsigned`.
    fn unsigned_db(name: &str) -> (Db, PathBuf) {
        let dir = std::env::temp_dir().join(format!("apkg-ctrl-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let unsigned = dir.join("unsigned");
        std::fs::create_dir_all(&unsigned).unwrap();
        let mut cfg = Config::new("main", dir.join("data"));
        cfg.offline = true;
        cfg.unsigned = Some(unsigned.clone());
        for n in ["b.1.0", "a.2.0", "a.10.0"] {
            squashfs(&unsigned.join(format!("test.{n}.{}.squashfs", cfg.archos)));
        }
        (Db::open(cfg).unwrap(), unsigned)
    }

    #[test]
    fn list_cache_serves_the_same_body() {
        let (db, unsigned) = unsigned_db("list");
        let ctrl = Ctrl::new(db.clone());
        let uncached = || render_list(&db.list_unsigned(), &db.primary().list());
        let (status, first) = ctrl.route("GET", "/apkgdb/main?action=list");
        assert_eq!(status, "200 OK");
        assert_eq!(first, uncached());
        assert_eq!(first.lines().count(), 3, "{first:?}");
        assert_eq!(ctrl.route("GET", "/apkgdb/main?action=list").1, first);
        assert_eq!(ctrl.list(&db.primary()), first);
        // a new image is listed once the directory is scanned again
        squashfs(&unsigned.join(format!("test.c.1.{}.squashfs", db.archos())));
        std::thread::sleep(Duration::from_millis(1100));
        let second = ctrl.route("GET", "/apkgdb/main?action=list").1;
        assert_eq!(second, uncached());
        assert_eq!(second.lines().count(), 4, "{second:?}");
    }

    #[test]
    fn routes_answer_as_before() {
        let (db, _) = unsigned_db("route");
        let ctrl = Ctrl::new(db);
        assert_eq!(
            ctrl.route("GET", "/"),
            (
                "200 OK",
                "apkg control channel\n\napkgdb: db related endpoints\n".into()
            )
        );
        assert_eq!(ctrl.route("POST", "/").0, "405 Method Not Allowed");
        assert_eq!(ctrl.route("GET", "/nope").0, "404 Not Found");
        assert_eq!(ctrl.route("GET", "/apkgdb/other").0, "404 Not Found");
        let (status, body) = ctrl.route("HEAD", "/apkgdb/main");
        assert_eq!(status, "200 OK");
        assert!(
            body.starts_with("APKGDB STATUS\n\nName: main\n"),
            "{body:?}"
        );
        assert_eq!(
            ctrl.route("GET", "/apkgdb/main?sub=nope").0,
            "400 Bad Request"
        );
    }

    // ---- randomized robustness of the control socket ----

    /// xorshift64*: deterministic random inputs (a seed reproduces a
    /// failure), without a dependency.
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

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }

        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[self.below(xs.len())]
        }

        /// Up to `max` pieces of `parts` in a row.
        fn join(&mut self, parts: &[&str], max: usize) -> String {
            (0..self.below(max + 1))
                .map(|_| *self.pick(parts))
                .collect()
        }
    }

    /// Hands out its bytes in chunks of random sizes, then the end of the
    /// stream; counts what was read.
    struct Chunked {
        data: Vec<u8>,
        pos: usize,
        rng: Rng,
    }

    impl Read for Chunked {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let left = self.data.len() - self.pos;
            let n = buf.len().min(left).min(1 + self.rng.below(200));
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    impl TimedRead for Chunked {
        fn set_read_timeout(&self, _: Duration) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A random request head: mostly plausible lines, with odd line ends,
    /// long runs, invalid UTF-8 and stray bytes.
    fn random_head(rng: &mut Rng) -> Vec<u8> {
        const LINE: &[&str] = &[
            "GET ",
            "HEAD ",
            "POST ",
            "/",
            "apkgdb/",
            "main",
            "?",
            "&",
            "sub=",
            "action=list",
            "linux.arm64",
            "=",
            " ",
            "HTTP/1.1",
            "Host: x",
            ": ",
            "\t",
            "%00",
            "é",
            "\r",
        ];
        const ENDS: &[&str] = &["\r\n", "\n", "\r\n", "\n\r", ""];
        let mut b = Vec::new();
        for _ in 0..rng.below(12) {
            b.extend_from_slice(rng.join(LINE, 12).as_bytes());
            match rng.below(20) {
                0 => b.extend(std::iter::repeat_n(b'A', rng.below(20_000))),
                1 => b.extend_from_slice(&[0xff, 0xfe, 0x80, 0]),
                2 => b.extend((0..rng.below(64)).map(|_| rng.next() as u8)),
                _ => {}
            }
            b.extend_from_slice(rng.pick(ENDS).as_bytes());
        }
        if rng.below(2) == 0 {
            b.extend_from_slice(b"\r\n");
        }
        b
    }

    #[test]
    fn random_heads_are_read_within_the_limits() {
        let mut rng = Rng::new(11);
        let start = Instant::now();
        for case in 0..5_000 {
            let lim = if rng.below(2) == 0 {
                test_limits()
            } else {
                CTRL_LIMITS
            };
            let data = random_head(&mut rng);
            // the result does not depend on how the bytes arrive
            let mut results = Vec::new();
            for seed in [1, 2, rng.next()] {
                let mut r = Chunked {
                    data: data.clone(),
                    pos: 0,
                    rng: Rng::new(seed),
                };
                let got = read_head(&mut r, &lim, far());
                assert!(r.pos <= lim.max_head, "case {case}: read {} bytes", r.pos);
                results.push(got);
            }
            assert!(
                results.windows(2).all(|w| w[0] == w[1]),
                "case {case}: {results:?}"
            );
            match &results[0] {
                Ok(line) => {
                    assert!(!line.contains('\n'), "case {case}");
                    // (invalid bytes count as one character each)
                    assert!(line.chars().count() <= lim.max_line, "case {case}");
                }
                Err(Reject::Closed) => assert!(data.is_empty(), "case {case}"),
                Err(Reject::Timeout) => panic!("case {case}: timed out"),
                Err(_) => {}
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn query_params_are_whole_keys() {
        const PARTS: &[&str] = &[
            "sub",
            "action",
            "=",
            "&",
            "list",
            "linux.arm64",
            "s",
            "é",
            "",
        ];
        let mut rng = Rng::new(12);
        for case in 0..20_000 {
            let q = rng.join(PARTS, 10);
            let key = *rng.pick(&["sub", "action", "", "s"]);
            // the first `key=value` (or bare `key`) of the `&`-separated
            // pairs, as written by hand
            let want = q.split('&').find_map(|kv| match kv.split_once('=') {
                Some((k, v)) if k == key => Some(v),
                None if kv == key => Some(""),
                _ => None,
            });
            assert_eq!(query_param(&q, key), want, "case {case}: {q:?} {key:?}");
        }
    }

    #[test]
    fn random_targets_get_an_answer() {
        const TARGET: &[&str] = &[
            "/",
            "apkgdb",
            "/apkgdb/",
            "main",
            "other",
            "?",
            "&",
            "sub=",
            "action=",
            "list",
            "linux.amd64",
            "linux.arm64",
            "any.any",
            "darwin.riscv64",
            "nope",
            "=",
            "%2F",
            "..",
            "é",
            "\u{0}",
        ];
        let (db, _) = unsigned_db("fuzz-route");
        let ctrl = Ctrl::new(db);
        let mut rng = Rng::new(13);
        let start = Instant::now();
        for case in 0..3_000 {
            let method = *rng.pick(&["GET", "HEAD", "POST", "", "get", "GET\u{0}"]);
            let target = rng.join(TARGET, 10);
            let t = Instant::now();
            let (status, body) = ctrl.route(method, &target);
            assert!(t.elapsed() < Duration::from_secs(1), "case {case}: slow");
            assert!(
                [
                    "200 OK",
                    "400 Bad Request",
                    "404 Not Found",
                    "405 Method Not Allowed",
                    "500 Internal Server Error",
                    "503 Service Unavailable",
                ]
                .contains(&status),
                "case {case}: {method:?} {target:?}: {status}"
            );
            assert!(!body.is_empty(), "case {case}");
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn random_bytes_on_the_socket_get_a_response() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let lim = CtrlLimits {
            max_conns: 64,
            ..CTRL_LIMITS
        };
        let handler: Arc<Handler> = Arc::new(|_: &str, _: &str| ("200 OK", "ok\n".to_string()));
        std::thread::spawn(move || serve_tcp(l, lim, Arc::default(), handler));
        let mut rng = Rng::new(14);
        let start = Instant::now();
        for case in 0..200 {
            let data = random_head(&mut rng);
            let mut c = TcpStream::connect(addr).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            // the server may answer (and close) before all is sent
            let _ = c.write_all(&data);
            let _ = c.shutdown(std::net::Shutdown::Write);
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
            assert!(
                out.starts_with(b"HTTP/1.1 ") || (out.is_empty() && data.is_empty()),
                "case {case}: {:?}",
                String::from_utf8_lossy(&out)
            );
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "{:?}",
            start.elapsed()
        );
    }
}
