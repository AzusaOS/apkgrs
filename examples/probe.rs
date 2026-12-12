//! Check the programs `apkg` runs to learn whether this machine runs
//! 32-bit binaries (see `apkg::fuse::can_run`).
//!
//! ```text
//! cargo run --features fuse --example probe -- [output dir]
//! ```
//!
//! Prints whether the host's 32-bit companion platform (`linux.386` on
//! amd64, `linux.arm` on arm64) runs here. With a directory, also writes
//! each probe program to it as `probe-<arch>` (mode 0755), so it can be
//! inspected or run elsewhere, e.g. under `qemu-arm`.

#[cfg(feature = "fuse")]
fn main() -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    use apkg::{Arch, ArchOs};

    if let Some(dir) = std::env::args_os().nth(1) {
        let dir = std::path::PathBuf::from(dir);
        std::fs::create_dir_all(&dir)?;
        for arch in [Arch::X86, Arch::Arm] {
            let program = apkg::fuse::probe_program(arch).expect("a probe for this arch");
            let path = dir.join(format!("probe-{}", arch.as_str()));
            std::fs::write(&path, &program)?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))?;
            println!("wrote {} ({} bytes)", path.display(), program.len());
        }
    }

    let host = ArchOs::host();
    match host.compat() {
        Some(compat) => {
            let runs = apkg::fuse::can_run(compat, &std::env::temp_dir());
            println!("host {host}: {compat} binaries run: {runs}");
        }
        None => println!("host {host}: no 32-bit companion platform"),
    }
    Ok(())
}

#[cfg(not(feature = "fuse"))]
fn main() {
    eprintln!("build with --features fuse");
    std::process::exit(2);
}
