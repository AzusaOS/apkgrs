//! What [`oscall`] does not wrap: the signal mask with a signalfd, an
//! eventfd, and terminal echo. Each is a few raw system calls made through
//! `oscall::raw::linux`, so there is no libc and no inline assembly here;
//! everything else (mounts, descriptor flags, poll, limits, identity, fd
//! passing) is called from oscall directly where it is used.

#![allow(unsafe_code)]

use std::io;

#[cfg(any(target_os = "linux", target_os = "fullrust"))]
use oscall::raw::linux::syscall;

/// `O_CLOEXEC`, which `SFD_CLOEXEC` and `EFD_CLOEXEC` are.
#[cfg(feature = "fuse")]
const O_CLOEXEC: usize = 0o2000000;

/// A non-blocking, close-on-exec eventfd.
#[cfg(feature = "fuse")]
pub fn eventfd() -> io::Result<std::fs::File> {
    const EFD_NONBLOCK: usize = 0o4000;
    // SAFETY: eventfd2 takes two integers and returns a new descriptor.
    let fd = unsafe { syscall!(EVENTFD2, 0, O_CLOEXEC | EFD_NONBLOCK) }?;
    // SAFETY: the descriptor was just created and nothing else owns it.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd as i32) })
}

#[cfg(feature = "fuse")]
pub use oscall::process::unix::{SIGHUP, SIGINT, SIGTERM, SIGUSR2};

/// Block `signals` for the calling thread (threads spawned afterwards
/// inherit the mask) and return a signalfd delivering them.
///
/// oscall's `Signals` installs handlers instead and leaves the signals
/// unblocked, which would let them interrupt system calls in any thread:
/// the daemon wants them blocked everywhere and only read from here.
#[cfg(feature = "fuse")]
pub fn signalfd(signals: &[i32]) -> io::Result<std::fs::File> {
    const SIG_BLOCK: usize = 0;
    let mut mask: u64 = 0;
    for &s in signals {
        mask |= 1 << (s - 1);
    }
    // SAFETY: the kernel reads one 8-byte sigset_t from `mask` in both
    // calls; rt_sigprocmask writes nothing (the old-set pointer is null),
    // and signalfd4 returns a new descriptor.
    let fd = unsafe {
        syscall!(RT_SIGPROCMASK, SIG_BLOCK, &raw const mask, 0, 8)?;
        syscall!(SIGNALFD4, -1i32, &raw const mask, 8, O_CLOEXEC)?
    };
    // SAFETY: the descriptor was just created and nothing else owns it.
    Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(fd as i32) })
}

/// Read one signal number from a signalfd.
#[cfg(feature = "fuse")]
pub fn read_signal(f: &mut std::fs::File) -> io::Result<i32> {
    use std::io::Read;
    let mut info = [0u8; 128]; // struct signalfd_siginfo
    f.read_exact(&mut info)?;
    Ok(i32::from_ne_bytes(info[..4].try_into().unwrap()))
}

/// Read a line from the terminal on `fd` with echo turned off (for
/// passphrases). The trailing newline is removed.
#[cfg(all(feature = "tools", any(target_os = "linux", target_os = "fullrust")))]
pub fn read_password(fd: i32) -> io::Result<String> {
    const TCGETS: usize = 0x5401;
    const TCSETS: usize = 0x5402;
    const ECHO: u32 = 0o10;
    // SAFETY: the caller hands over a descriptor it keeps open for the call.
    let handle = unsafe { oscall::BorrowedHandle::borrow_raw(fd) };
    // struct termios: c_iflag, c_oflag, c_cflag, c_lflag (u32 each), then
    // c_line and c_cc; 60 bytes is more than the kernel copies.
    let mut t = [0u8; 60];
    // SAFETY: TCGETS writes a struct termios, which fits in `t`.
    unsafe { syscall!(IOCTL, fd, TCGETS, t.as_mut_ptr()) }?;
    let saved = t;
    let lflag = u32::from_ne_bytes(t[12..16].try_into().unwrap()) & !ECHO;
    t[12..16].copy_from_slice(&lflag.to_ne_bytes());
    // SAFETY: TCSETS reads a struct termios from `t`.
    unsafe { syscall!(IOCTL, fd, TCSETS, t.as_ptr()) }?;
    let mut line = Vec::new();
    let res = (|| -> io::Result<()> {
        let mut b = [0u8; 1];
        loop {
            let n = oscall::io::read(handle, &mut b)?;
            if n == 0 || b[0] == b'\n' {
                return Ok(());
            }
            line.push(b[0]);
        }
    })();
    // SAFETY: as above, from `saved`.
    let _ = unsafe { syscall!(IOCTL, fd, TCSETS, saved.as_ptr()) };
    res?;
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "passphrase is not UTF-8"))
}

/// Read a line from the terminal on `fd` with echo turned off: not
/// available on this system.
#[cfg(all(
    feature = "tools",
    not(any(target_os = "linux", target_os = "fullrust"))
))]
pub fn read_password(_fd: i32) -> io::Result<String> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

// ---- mounts ------------------------------------------------------------------

/// `ENOTCONN`: what the kernel answers for a FUSE mount whose server is gone.
#[cfg(feature = "fuse")]
const ENOTCONN: i32 = 107;

/// Whether `path` is a FUSE mount whose server is gone.
#[cfg(feature = "fuse")]
pub fn is_dead_mount(path: &std::path::Path) -> bool {
    matches!(std::fs::symlink_metadata(path), Err(e) if e.raw_os_error() == Some(ENOTCONN))
}

/// Lazily detach whatever is mounted on `path`: directly as root, through
/// `fusermount -u -z` otherwise.
#[cfg(feature = "fuse")]
pub fn detach(path: &std::path::Path) -> io::Result<()> {
    if oscall::process::linux::effective_user_id() == 0 {
        return oscall::fs::linux::unmount(
            path.to_str().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
            })?,
            oscall::fs::linux::UnmountFlags::DETACH,
        )
        .map_err(io::Error::from);
    }
    for bin in ["fusermount3", "fusermount"] {
        if let Ok(s) = std::process::Command::new(bin)
            .arg("-u")
            .arg("-z")
            .arg("--")
            .arg(path)
            .status()
            && s.success()
        {
            return Ok(());
        }
    }
    Err(io::Error::other(format!(
        "fusermount -u failed on {}",
        path.display()
    )))
}

/// The mounts on `path` (innermost last), as `(fstype, super options)`,
/// from `/proc/self/mountinfo`; empty if it can't be read.
#[cfg(feature = "fuse")]
pub fn mounts_at(path: &std::path::Path) -> Vec<(String, String)> {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let want = path.as_os_str().as_encoded_bytes();
    info.lines()
        .filter_map(|line| {
            let (left, right) = line.split_once(" - ")?;
            let point = left.split(' ').nth(4)?;
            if unescape_mountinfo(point) != want {
                return None;
            }
            let mut r = right.split(' ');
            let fstype = r.next()?.to_string();
            let opts = r.nth(1).unwrap_or("").to_string();
            Some((fstype, opts))
        })
        .collect()
}

/// The per-mount-point options (`ro,nosuid,...`) of the innermost mount on
/// `path`, from `/proc/self/mountinfo`; `None` if there is no mount there
/// or it can't be read.
#[cfg(feature = "fuse")]
pub fn mount_point_options(path: &std::path::Path) -> Option<String> {
    let info = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mount_point_options_in(&info, path.as_os_str().as_encoded_bytes())
}

#[cfg(feature = "fuse")]
fn mount_point_options_in(info: &str, want: &[u8]) -> Option<String> {
    info.lines()
        .filter_map(|line| {
            let (left, _) = line.split_once(" - ")?;
            let mut f = left.split(' ').skip(4);
            let point = f.next()?;
            let opts = f.next()?;
            (unescape_mountinfo(point) == want).then(|| opts.to_string())
        })
        .next_back()
}

/// mountinfo escapes space, tab, newline and backslash as `\ooo`.
#[cfg(feature = "fuse")]
fn unescape_mountinfo(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            out.push((b[i + 1] - b'0') * 64 + (b[i + 2] - b'0') * 8 + (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

#[cfg(all(test, feature = "fuse"))]
mod tests {
    #[test]
    fn mountinfo_escapes() {
        assert_eq!(
            super::unescape_mountinfo(r"/pkg/my\040dir\134x"),
            b"/pkg/my dir\\x"
        );
        assert_eq!(super::unescape_mountinfo(r"/a\04"), b"/a\\04");
        assert_eq!(super::unescape_mountinfo("/pkg/main"), b"/pkg/main");
    }

    #[test]
    fn mount_point_options_of_the_innermost_mount() {
        let info = "\
30 1 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
40 30 0:38 / /pkg/main rw,relatime - tmpfs none rw\n\
43 40 0:39 / /pkg/main ro,nosuid,nodev,noatime - fuse.apkg apkg ro,user_id=0\n";
        assert_eq!(
            super::mount_point_options_in(info, b"/pkg/main").as_deref(),
            Some("ro,nosuid,nodev,noatime")
        );
        assert_eq!(
            super::mount_point_options_in(info, b"/").as_deref(),
            Some("rw,relatime")
        );
        assert_eq!(super::mount_point_options_in(info, b"/pkg"), None);
    }

    #[test]
    fn root_is_a_mount_and_not_dead() {
        assert!(!super::mounts_at(std::path::Path::new("/")).is_empty());
        assert!(!super::is_dead_mount(std::path::Path::new("/")));
    }

    /// The probe programs are well-formed 32-bit little-endian executables
    /// for their machine, whose single loadable segment covers the whole
    /// file and holds the entry point.
    #[test]
    fn probe_programs_are_well_formed() {
        use crate::Arch;
        let u16_at = |b: &[u8], o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
        let u32_at = |b: &[u8], o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        for (arch, machine) in [(Arch::X86, 3), (Arch::Arm, 40)] {
            let b = super::probe_program(arch).unwrap();
            assert_eq!(&b[..4], b"\x7fELF", "{arch}");
            assert_eq!(b[4], 1, "{arch}: ELFCLASS32");
            assert_eq!(b[5], 1, "{arch}: little-endian");
            assert_eq!(b[6], 1, "{arch}: EV_CURRENT");
            assert_eq!(u16_at(&b, 16), 2, "{arch}: ET_EXEC");
            assert_eq!(u16_at(&b, 18), machine, "{arch}: e_machine");
            assert_eq!(u32_at(&b, 20), 1, "{arch}: e_version");
            if arch == Arch::Arm {
                // EABI version 5, which the kernel's EABI-only ARM needs
                assert_eq!(u32_at(&b, 36) >> 24, 5, "{arch}: EABI");
            }
            assert_eq!(u16_at(&b, 40), 52, "{arch}: e_ehsize");
            assert_eq!(u16_at(&b, 42), 32, "{arch}: e_phentsize");
            assert_eq!(u16_at(&b, 44), 1, "{arch}: e_phnum");
            let entry = u32_at(&b, 24);
            let ph = u32_at(&b, 28) as usize;
            assert!(ph + 32 <= b.len(), "{arch}: program header in the file");
            let p = |i: usize| u32_at(&b, ph + 4 * i);
            let (kind, offset, vaddr, filesz, memsz, flags) = (p(0), p(1), p(2), p(4), p(5), p(6));
            assert_eq!(kind, 1, "{arch}: PT_LOAD");
            assert_eq!(offset, 0, "{arch}: segment starts the file");
            assert_eq!(filesz as usize, b.len(), "{arch}: segment covers the file");
            assert!(memsz >= filesz, "{arch}: p_memsz");
            assert_eq!(flags & 1, 1, "{arch}: executable segment");
            assert_eq!(vaddr % 0x1000, 0, "{arch}: page-aligned segment");
            let code = vaddr + ph as u32 + 32;
            assert!(
                entry >= code && entry < vaddr + filesz,
                "{arch}: entry in the code"
            );
        }
        assert!(super::probe_program(Arch::Amd64).is_none());
    }

    /// On x86_64 the i386 probe either runs (exit 0) or is refused, but it
    /// returns either way: kernels without IA32 emulation say no, so the
    /// answer itself isn't asserted. CI runs the probes for real.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn i386_probe_returns() {
        let dir = std::env::temp_dir();
        let program = super::probe_program(crate::Arch::X86).unwrap();
        let runs = super::runs(&program, &dir);
        eprintln!("i386 probe runs here: {runs}");
        // the ARM probe returns too: refused (ENOEXEC), or run through a
        // binfmt_misc emulator if one is registered
        let arm = super::probe_program(crate::Arch::Arm).unwrap();
        eprintln!("ARM probe runs here: {}", super::runs(&arm, &dir));
    }
}

/// A minimal static 32-bit program for `arch` that exits with status 0:
/// an ELF header, one loadable segment, and the code (`exit(0)` through
/// the 32-bit system call entry). `None` for architectures without one.
#[cfg(feature = "fuse")]
pub fn probe_program(arch: crate::Arch) -> Option<Vec<u8>> {
    use crate::Arch;
    const VADDR: u32 = 0x10000;
    const EHDR: usize = 52;
    const PHDR: usize = 32;
    let (machine, flags, code): (u16, u32, &[u8]) = match arch {
        // xor ebx, ebx; mov eax, 1 (exit); int 0x80
        Arch::X86 => (3, 0, &[0x31, 0xdb, 0xb8, 1, 0, 0, 0, 0xcd, 0x80]),
        // mov r0, #0; mov r7, #1 (exit); svc #0 (EABI 5)
        Arch::Arm => (
            40,
            0x0500_0000,
            &[
                0x00, 0x00, 0xa0, 0xe3, 0x01, 0x70, 0xa0, 0xe3, 0x00, 0x00, 0x00, 0xef,
            ],
        ),
        _ => return None,
    };
    let size = (EHDR + PHDR + code.len()) as u32;
    let entry = VADDR + (EHDR + PHDR) as u32;
    let mut b = Vec::with_capacity(size as usize);
    // e_ident: ELF, 32-bit, little-endian, version 1
    b.extend_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b.extend_from_slice(&machine.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // version
    b.extend_from_slice(&entry.to_le_bytes());
    b.extend_from_slice(&(EHDR as u32).to_le_bytes()); // e_phoff
    b.extend_from_slice(&0u32.to_le_bytes()); // e_shoff
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&(EHDR as u16).to_le_bytes());
    b.extend_from_slice(&(PHDR as u16).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
    b.extend_from_slice(&[0; 6]); // no section headers
    // PT_LOAD of the whole file, read + execute
    for v in [1, 0, VADDR, VADDR, size, size, 5, 0x1000] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(code);
    Some(b)
}

/// Whether this machine runs `program` (exit status 0). It is run from
/// a memory file, or if that can't be executed, from a temporary file in
/// `dir`.
#[cfg(feature = "fuse")]
pub fn runs(program: &[u8], dir: &std::path::Path) -> bool {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};
    const MFD_CLOEXEC: usize = 1;
    const ENOEXEC: i32 = 8;
    let run = |path: &std::path::Path| {
        Command::new(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
    };
    // SAFETY: the name is NUL-terminated; the call only makes a descriptor.
    let memfd = unsafe { syscall!(MEMFD_CREATE, c"apkg-probe".as_ptr(), MFD_CLOEXEC) };
    if let Ok(fd) = memfd {
        // SAFETY: the descriptor was just made and belongs to nothing else.
        let mut f: std::fs::File = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd as i32) };
        if f.write_all(program).is_ok() {
            let path = std::path::PathBuf::from(format!("/proc/self/fd/{}", f.as_raw_fd()));
            match run(&path) {
                Ok(s) => return s.success(),
                // the kernel doesn't take that binary format
                Err(e) if e.raw_os_error() == Some(ENOEXEC) => return false,
                // memory files can't be executed here: try a real file
                Err(_) => {}
            }
        }
    }
    let path = dir.join(format!(".probe.{}", std::process::id()));
    let res = (|| {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)?;
        f.write_all(program)?;
        drop(f);
        run(&path)
    })();
    let _ = std::fs::remove_file(&path);
    res.is_ok_and(|s| s.success())
}
