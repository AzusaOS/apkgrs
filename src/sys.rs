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
