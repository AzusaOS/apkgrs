//! Library behaviour that needs no network: custom fetchers, offline mode,
//! structured network errors, the log handler.

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use apkg::{Config, Db, Error, Fetcher, Response};

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("apkg-lib-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Answers every request with a fixed status, recording the URLs.
struct Fixed {
    status: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl Fetcher for Fixed {
    fn get(&self, url: &str, _range: Option<(u64, u64)>) -> apkg::Result<Response> {
        self.seen.lock().unwrap().push(url.to_string());
        Ok(Response::new(self.status, Vec::new()))
    }
}

/// Never gets an answer.
struct Down;

impl Fetcher for Down {
    fn get(&self, url: &str, _range: Option<(u64, u64)>) -> apkg::Result<Response> {
        Err(Error::unreachable(
            url,
            io::Error::from(io::ErrorKind::ConnectionRefused),
        ))
    }
}

#[test]
fn custom_fetcher_is_used_and_http_statuses_are_structured() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = Config::new("main", tmp("fetcher")).with_fetcher(Fixed {
        status: 404,
        seen: seen.clone(),
    });
    cfg.prefix = "https://repo.example/".into();
    let e = Db::open(cfg).unwrap_err();
    assert_eq!(e.status_code(), Some(404), "{e}");
    assert!(!e.is_unreachable());
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert!(
        seen[0].starts_with("https://repo.example/db/main/") && seen[0].ends_with("/LATEST.jwt"),
        "{seen:?}"
    );
}

#[test]
fn unreachable_repository_is_told_apart() {
    let cfg = Config::new("main", tmp("down")).with_fetcher(Down);
    let e = Db::open(cfg).unwrap_err();
    assert!(e.is_unreachable(), "{e}");
    assert_eq!(e.status_code(), None);
    match e {
        Error::Unreachable { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::ConnectionRefused)
        }
        other => panic!("{other}"),
    }
}

#[test]
fn offline_mode_never_fetches() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut cfg = Config::new("main", tmp("offline")).with_fetcher(Fixed {
        status: 200,
        seen: seen.clone(),
    });
    cfg.offline = true;
    // no local index and no network: opening fails, without a request
    let e = Db::open(cfg).unwrap_err();
    match &e {
        Error::Unreachable { source, .. } => {
            assert_eq!(source.kind(), io::ErrorKind::NotConnected)
        }
        other => panic!("{other}"),
    }
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn log_lines_go_to_the_handler() {
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = lines.clone();
    apkg::set_logger(Some(Box::new(move |l: &str| {
        sink.lock().unwrap().push(l.to_string())
    })));
    // a damaged local index is logged (and ignored) when the db is opened
    let dir = tmp("logger");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main.linux.amd64.apkgdb"), b"garbage").unwrap();
    let mut cfg = Config::new("main", &dir).with_fetcher(Down);
    cfg.archos = apkg::ArchOs::parse("linux.amd64").unwrap();
    let _ = Db::open(cfg);
    apkg::set_logger(None);
    let lines = lines.lock().unwrap();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("apkgdb: ignoring damaged index")),
        "{lines:?}"
    );
    assert!(lines.iter().all(|l| !l.ends_with('\n')));
}

/// A glibc `ld.so.cache` (new format) with one x86-64 entry.
fn ld_fragment(soname: &str, target: &str) -> Vec<u8> {
    let mut v = b"glibc-ld.so.cache1.1".to_vec();
    let strings = format!("{soname}\0{target}\0");
    v.extend_from_slice(&1u32.to_le_bytes()); // nlibs
    v.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    v.extend_from_slice(&[0; 4 + 4 + 12]); // flags, pad, extension, unused
    let table = (v.len() + 24) as u32;
    v.extend_from_slice(&0x303i32.to_le_bytes());
    v.extend_from_slice(&table.to_le_bytes());
    v.extend_from_slice(&(table + soname.len() as u32 + 1).to_le_bytes());
    v.extend_from_slice(&[0; 4 + 8]); // os version, hwcap
    v.extend_from_slice(strings.as_bytes());
    v
}

/// Write a squashfs image at `path` holding `/bin/hello` = `content`, and
/// `/.ld.so.cache` = `ldso` if given.
fn squashfs_image_with(path: &std::path::Path, content: &[u8], ldso: Option<&[u8]>) {
    use fstool::fs::FileSource;
    use fstool::fs::squashfs::{EntryMeta, FormatOpts, Squashfs};
    let _ = std::fs::remove_file(path);
    let mut dev = fstool::block::FileBackend::create(path, 1 << 20).unwrap();
    let mut sq = Squashfs::format(&mut dev, &FormatOpts::default()).unwrap();
    let dir = EntryMeta {
        mode: 0o755,
        ..EntryMeta::default()
    };
    sq.create_dir(&mut dev, "/bin", dir, Vec::new()).unwrap();
    let src = FileSource::Reader {
        reader: Box::new(std::io::Cursor::new(content.to_vec())),
        len: content.len() as u64,
    };
    sq.create_file(&mut dev, "/bin/hello", src, dir, Vec::new())
        .unwrap();
    if let Some(l) = ldso {
        let src = FileSource::Reader {
            reader: Box::new(std::io::Cursor::new(l.to_vec())),
            len: l.len() as u64,
        };
        sq.create_file(
            &mut dev,
            "/.ld.so.cache",
            src,
            EntryMeta::default(),
            Vec::new(),
        )
        .unwrap();
    }
    sq.flush(&mut dev).unwrap();
}

fn squashfs_image(path: &std::path::Path, content: &[u8]) {
    squashfs_image_with(path, content, None)
}

#[test]
fn unsigned_images_are_served_offline_and_win() {
    let dir = tmp("unsigned");
    let udir = dir.join("unsigned");
    std::fs::create_dir_all(&udir).unwrap();
    let img = |v: &str| udir.join(format!("test.hello.core.{v}.linux.amd64.squashfs"));
    squashfs_image(&img("1.0"), b"one");
    let libhello = "/pkg/main/test.hello.core.1.10.linux.amd64/lib64/libhello.so.1";
    squashfs_image_with(
        &img("1.10"),
        b"ten",
        Some(&ld_fragment("libhello.so.1", libhello)),
    );
    std::fs::write(udir.join("not-a-package.txt"), b"x").unwrap();
    let mut cfg = Config::new("main", &dir);
    cfg.archos = apkg::ArchOs::parse("linux.amd64").unwrap();
    cfg.offline = true;
    cfg.unsigned = Some(udir.clone());
    // no index, no network: opens anyway, for the unsigned packages
    let db = Db::open(cfg).unwrap();
    assert_eq!(
        db.list_unsigned(),
        [
            "test.hello.core.1.0.linux.amd64",
            "test.hello.core.1.10.linux.amd64"
        ]
    );
    // listed like repository packages, the latest one current
    let names = |all| {
        db.list_packages(db.archos(), "test.", "", all, 100)
            .unwrap()
            .into_iter()
            .map(|p| (p.name, p.current, p.unsigned))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(false),
        [("test.hello.core.1.10.linux.amd64".to_string(), true, true)]
    );
    assert_eq!(names(true).len(), 2);
    assert!(!names(true)[0].1);
    // a prefix links to the latest version (1.10 > 1.0, numerically)
    let p = db.find("test.hello.core").unwrap();
    assert_eq!(p.name(), "test.hello.core.1.10.linux.amd64");
    assert!(p.is_unsigned());
    assert_eq!(p.read_file("/bin/hello").unwrap(), b"ten");
    assert_eq!(
        p.meta().unwrap().get("unsigned").map(|v| v.to_json()),
        Some("true".into())
    );
    // the exact name is the package itself; prefixes only end at a '.'
    assert!(matches!(
        db.lookup("test.hello.core.1.0.linux.amd64").unwrap(),
        apkg::Lookup::PackageRoot(p) if p.read_file("/bin/hello").unwrap() == b"one"
    ));
    assert!(matches!(
        db.lookup("test.hello").unwrap(),
        apkg::Lookup::PackageLink(_)
    ));
    assert!(db.lookup("test.hel").unwrap_err().is_not_found());
    // its libraries are in the merged ld.so.cache
    let has = |cache: &[u8], s: &str| cache.windows(s.len()).any(|w| w == s.as_bytes());
    let cache = db.ldso_cache();
    assert!(has(&cache, libhello) && has(&cache, "libhello.so.1"));
    // never deleted by cache cleanup, never filled
    db.clean_cache(std::time::Duration::ZERO).unwrap();
    assert!(img("1.10").exists() && img("1.0").exists());
    assert_eq!(db.fill_step(1 << 20).unwrap(), None);
    // rebuilt in place: the new image is served (after the next rescan)
    std::thread::sleep(std::time::Duration::from_millis(1100));
    squashfs_image(&img("1.10"), b"ten, rebuilt");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let p = db.find("test.hello.core").unwrap();
    assert_eq!(p.read_file("/bin/hello").unwrap(), b"ten, rebuilt");
    // removed: the older one is next, and its libraries are gone
    std::fs::remove_file(img("1.10")).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert!(!has(&db.ldso_cache(), libhello));
    assert_eq!(
        db.find("test.hello.core").unwrap().name(),
        "test.hello.core.1.0.linux.amd64"
    );
}
