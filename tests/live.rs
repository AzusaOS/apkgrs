//! Tests against the live repository; run with `cargo test -- --ignored`.

use std::time::Duration;

use apkg::{Config, Db};

#[test]
#[ignore = "needs the live repository"]
fn idle_packages_unload_and_reopen() {
    let dir = std::env::temp_dir().join(format!("apkg-live-unload-{}", std::process::id()));
    let db = Db::open(Config::new("main", &dir)).unwrap();
    let p = db.find("sys-libs.zlib.libs").unwrap();
    let ino = p.start_ino();
    let first = p.read_file("/.ld.so.conf").unwrap();
    assert!(p.is_open());
    // used just now: kept
    assert_eq!(db.unload_idle(Duration::from_secs(600)), 0);
    assert!(p.is_open());
    // idle for any time at all: unloaded, file kept
    std::thread::sleep(Duration::from_millis(1100));
    assert_eq!(db.unload_idle(Duration::ZERO), 1);
    assert!(!p.is_open());
    assert!(p.local_path().exists());
    // reopened transparently, same data and inode numbers
    assert_eq!(p.read_file("/.ld.so.conf").unwrap(), first);
    assert!(p.is_open());
    assert_eq!(p.start_ino(), ino);
    let _ = std::fs::remove_dir_all(&dir);
}
