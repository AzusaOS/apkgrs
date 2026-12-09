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
