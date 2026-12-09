//! Bakes the build's date tag (`YYYYMMDDhhmmss`, UTC commit time) into the
//! binary, like the Go daemon's DATE_TAG. The self-updater compares it with
//! the version of `azusa.apkg.core`.
//!
//! Sources, in order: `APKG_DATE_TAG` in the environment, a `date_tag.txt`
//! file next to Cargo.toml (written by the release workflow, since the
//! fullrust build container does not see the runner's environment), the
//! commit time of the git checkout being built (as Go's `vcs.time`), else
//! `unknown` — which never self-updates.

use std::process::Command;

fn valid(s: &str) -> Option<String> {
    let s = s.trim();
    (s.len() == 14 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.to_string())
}

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .env("TZ", "UTC")
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Commit time of HEAD, when building from a git checkout of this crate
/// (not from a packaged crate, which has no `.git`).
fn git_commit_time() -> Option<String> {
    let toplevel = git(&["rev-parse", "--show-toplevel"])?;
    let manifest = std::env::var("CARGO_MANIFEST_DIR").ok()?;
    let same = std::fs::canonicalize(&toplevel).ok()? == std::fs::canonicalize(&manifest).ok()?;
    if !same {
        return None;
    }
    // rebuild the tag when HEAD moves (commit, checkout)
    for p in ["HEAD", "packed-refs"] {
        if let Some(path) = git(&["rev-parse", "--git-path", p]) {
            println!("cargo:rerun-if-changed={path}");
        }
    }
    if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"])
        && let Some(path) = git(&["rev-parse", "--git-path", &r])
    {
        println!("cargo:rerun-if-changed={path}");
    }
    valid(&git(&[
        "show",
        "-s",
        "--format=%cd",
        "--date=format-local:%Y%m%d%H%M%S",
        "HEAD",
    ])?)
}

fn main() {
    println!("cargo:rerun-if-env-changed=APKG_DATE_TAG");
    println!("cargo:rerun-if-changed=date_tag.txt");
    let tag = std::env::var("APKG_DATE_TAG")
        .ok()
        .and_then(|s| valid(&s))
        .or_else(|| {
            std::fs::read_to_string("date_tag.txt")
                .ok()
                .and_then(|s| valid(&s))
        })
        .or_else(git_commit_time)
        .unwrap_or_else(|| "unknown".to_string());
    println!("cargo:rustc-env=APKG_DATE_TAG={tag}");
}
