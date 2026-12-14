//! FUSE server exposing a [`Db`] as a read-only filesystem, speaking the
//! kernel protocol on `/dev/fuse` directly (no libfuse).
//!
//! Layout of the mount (e.g. `/pkg/main`):
//!
//! * the root is not listable; looking up a name resolves a package:
//!   an exact full name is the package directory, a partial name is a
//!   symlink to the latest matching full name;
//! * names may carry a `.os.arch` suffix to reach another platform's
//!   database;
//! * `ld.so.cache` is the merged loader cache of every library package.

// The protocol table lists more than this server uses.
#[allow(dead_code)]
mod abi;

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use abi::{FileAttr, InHeader, Out, u32_at, u64_at};

use crate::db::{self, Db, Node};
use crate::error::Error;
use crate::package::FileKind;
use crate::sync::LockExt as _;
use crate::sys;
use oscall::event::Interest;
use oscall::event::unix::poll_entry;
use oscall::fs::linux::MountFlags;
use oscall::process::linux::effective_user_id;

const ENOENT: i32 = 2;
const EIO: i32 = 5;
const EACCES: i32 = 13;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const EPERM: i32 = 1;
const EROFS: i32 = 30;
const ENOSYS: i32 = 38;
const EPROTO: i32 = 71;
const ENODEV: i32 = 19;
const EINTR: i32 = 4;
const EAGAIN: i32 = 11;

/// Largest read payload we negotiate (`max_read`, and `max_pages` for the
/// kernel's maximum of 256 pages): fewer requests for sequential reads.
const MAX_IO: u32 = 1024 * 1024;
/// Largest read answered in full (far above what any kernel asks).
const READ_CAP: u32 = 64 * 1024 * 1024;
/// Largest write payload we negotiate. The filesystem is read-only, but
/// the kernel wants request buffers of at least this plus headers.
const MAX_WRITE: u32 = 128 * 1024;
/// Request buffer: requests carry no read data (only replies do), so
/// `max_write` plus generous room for headers.
const BUF_SIZE: usize = MAX_WRITE as usize + 64 * 1024;
/// Entry and attribute cache timeout of names in the database root and of
/// `ld.so.cache`, seconds: a name may resolve to another package after a
/// database update.
const ROOT_TTL: u64 = 30;
/// Cache timeout of a name missing from the database root, seconds: it may
/// appear with a database update or a new unsigned image.
const ROOT_NEGATIVE_TTL: u64 = 1;
/// Entry and attribute cache timeout inside packages (found or missing
/// names alike), and of attributes that never change for an inode,
/// seconds. Package contents are immutable for the life of an inode.
const PKG_TTL: u64 = 3600;
/// Background requests (readahead, async reads) the kernel may have in
/// flight. Nearly every read of a file not in the page cache is one, and
/// those of every user share this limit: it must stay well above what one
/// user can tie up in this server (see [`pool`]), or a user whose reads
/// wait for downloads holds the kernel back from sending anyone's reads.
/// The kernel lowers it for a daemon without CAP_SYS_ADMIN to
/// `/proc/sys/fs/fuse/max_user_bgreq` (a few hundred per GiB of RAM).
const MAX_BACKGROUND: u16 = 512;
const CONGESTION_THRESHOLD: u16 = 384;
/// Most workers alive at once (at least the configured count). Workers
/// beyond the configured count are started when every worker is busy:
/// a request may wait for a download for up to 30 s, and those must not
/// keep cached requests from being answered.
const MAX_WORKERS: usize = 64;
/// A worker started beyond the configured count leaves after this long
/// without a request.
const IDLE_EXIT: Duration = Duration::from_secs(10);

/// Mount options.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct MountOptions {
    /// Let other users access the mount (`allow_other`).
    pub allow_other: bool,
    /// Value shown as the mount source.
    pub fsname: String,
}

impl Default for MountOptions {
    fn default() -> Self {
        MountOptions {
            allow_other: effective_user_id() == 0,
            fsname: "apkg".into(),
        }
    }
}

/// An active mount: the `/dev/fuse` channel and its mountpoint.
pub struct Mount {
    dev: Arc<File>,
    mountpoint: PathBuf,
    unmounted: AtomicBool,
}

impl std::fmt::Debug for Mount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mount")
            .field("mountpoint", &self.mountpoint)
            .finish()
    }
}

/// `f`'s descriptor, as oscall takes it.
fn handle(f: &impl AsFd) -> oscall::BorrowedHandle<'_> {
    f.as_fd().into()
}

/// Receive one file descriptor passed with SCM_RIGHTS over a unix socket.
fn recv_fd(sock: &std::os::unix::net::UnixStream) -> io::Result<std::os::fd::OwnedFd> {
    use oscall::net::unix::recv_with_handles;
    let sock = oscall::net::BorrowedSocket::from(handle(sock));
    let mut data = [0u8; 1];
    let mut fds = [None];
    let got = loop {
        let mut bufs = [oscall::io::IoSliceMut::new(&mut data)];
        match recv_with_handles(&sock, &mut bufs, &mut fds, oscall::net::RecvFlags::empty())
            .map_err(io::Error::from)
        {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => break r?,
        }
    };
    match fds[0].take() {
        Some(fd) if got.len > 0 => Ok(fd.into()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no file descriptor received",
        )),
    }
}

fn path_str(p: &Path) -> io::Result<&str> {
    p.to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "mountpoint is not valid UTF-8"))
}

impl Mount {
    /// Mount a FUSE filesystem on `mountpoint`. As root the kernel mount is
    /// done directly; otherwise `fusermount3` (or `fusermount`) is used.
    ///
    /// A dead mount left on `mountpoint` by a daemon that died (the kernel
    /// answers `ENOTCONN`) is detached first. A live apkg mount there is
    /// refused rather than mounted over.
    pub fn new(mountpoint: &Path, opts: &MountOptions) -> io::Result<Mount> {
        if sys::is_dead_mount(mountpoint) {
            crate::log!(
                "apkgfs: {} is a dead mount left by a previous daemon, detaching it",
                mountpoint.display()
            );
            sys::detach(mountpoint)?;
        } else if sys::mounts_at(mountpoint)
            .iter()
            .any(|(fstype, _)| fstype == "fuse.apkg")
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{} is already mounted by a running apkg",
                    mountpoint.display()
                ),
            ));
        }
        std::fs::create_dir_all(mountpoint)?;
        if effective_user_id() == 0 {
            Self::mount_direct(mountpoint, opts)
        } else {
            Self::mount_fusermount(mountpoint, opts)
        }
    }

    fn mount_direct(mountpoint: &Path, opts: &MountOptions) -> io::Result<Mount> {
        let dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")?;
        let mut data = format!(
            "fd={},rootmode=40000,user_id={},group_id={},max_read={MAX_IO}",
            dev.as_raw_fd(),
            oscall::process::linux::user_id(),
            oscall::process::linux::group_id()
        );
        if opts.allow_other {
            data.push_str(",allow_other");
        }
        // No `nosuid`: packages ship setuid programs (su, sudo, mount, ...)
        // and the root mount is where the system runs them from. Only root
        // gets here, and package contents are verified against the signed
        // database. The fusermount path stays nosuid; the kernel would not
        // allow otherwise.
        let flags = MountFlags::READ_ONLY | MountFlags::NO_DEV | MountFlags::NO_ATIME;
        oscall::fs::linux::mount(
            &opts.fsname,
            path_str(mountpoint)?,
            "fuse.apkg",
            flags,
            &data,
        )?;
        Self::ensure_suid(mountpoint);
        Ok(Mount {
            dev: Arc::new(dev),
            mountpoint: mountpoint.to_path_buf(),
            unmounted: AtomicBool::new(false),
        })
    }

    /// Check that the root mount honours setuid bits, and remount it without
    /// `nosuid` if it came up with it. A mount that stays `nosuid` (in a
    /// user namespace the flag can be locked) is reported and kept: all but
    /// the setuid programs still work.
    fn ensure_suid(mountpoint: &Path) {
        use oscall::fs::linux::{
            MountAttributes, MountSetAttr, MountSetAttrFlags, mount_setattr, remount_bind,
        };
        let nosuid = || {
            sys::mount_point_options(mountpoint)
                .is_some_and(|o| o.split(',').any(|f| f == "nosuid"))
        };
        if !nosuid() {
            return;
        }
        let Ok(path) = path_str(mountpoint) else {
            return;
        };
        // mount_setattr (Linux 5.12) clears the one flag; before that, the
        // flags of the mount point are replaced as a whole.
        let res = mount_setattr(
            None,
            path,
            MountSetAttrFlags::empty(),
            &MountSetAttr::new().clear(MountAttributes::NO_SUID),
        )
        .or_else(|_| {
            remount_bind(
                path,
                MountFlags::READ_ONLY | MountFlags::NO_DEV | MountFlags::NO_ATIME,
            )
        });
        match res {
            Ok(()) if !nosuid() => crate::log!(
                "apkgfs: {} was mounted nosuid, remounted without it",
                mountpoint.display()
            ),
            Ok(()) => crate::log!(
                "apkgfs: {} is still nosuid after a remount: setuid programs will not work",
                mountpoint.display()
            ),
            Err(e) => crate::log!(
                "apkgfs: {} is nosuid and could not be remounted ({e}): setuid programs will not work",
                mountpoint.display()
            ),
        }
    }

    fn mount_fusermount(mountpoint: &Path, opts: &MountOptions) -> io::Result<Mount> {
        use std::os::unix::net::UnixStream;
        let mut o = format!(
            "ro,nosuid,nodev,noatime,fsname={},subtype=apkg,max_read={MAX_IO}",
            opts.fsname
        );
        if opts.allow_other {
            o.push_str(",allow_other");
        }
        let mut last = io::Error::new(io::ErrorKind::NotFound, "fusermount not found");
        for bin in ["fusermount3", "fusermount"] {
            let (ours, theirs) = UnixStream::pair()?;
            oscall::io::set_inheritable(handle(&theirs), true)?;
            let child = Command::new(bin)
                .arg("-o")
                .arg(&o)
                .arg("--")
                .arg(mountpoint)
                .env("_FUSE_COMMFD", theirs.as_raw_fd().to_string())
                .spawn();
            drop(theirs);
            let mut child = match child {
                Ok(c) => c,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let fd = recv_fd(&ours);
            let status = child.wait()?;
            let fd = match fd {
                Ok(fd) => fd,
                Err(e) => {
                    return Err(io::Error::other(format!("{bin} failed ({status}): {e}")));
                }
            };
            let dev = File::from(fd);
            return Ok(Mount {
                dev: Arc::new(dev),
                mountpoint: mountpoint.to_path_buf(),
                unmounted: AtomicBool::new(false),
            });
        }
        Err(last)
    }

    /// Adopt a FUSE connection inherited from a previous process (see
    /// [`Server::graceful_exec`] and [`Handoff::from_env`]). The kernel
    /// mount already exists; unmounting later works as for a fresh mount.
    fn inherited(handoff: &Handoff) -> io::Result<Mount> {
        use std::os::fd::FromRawFd;
        if handoff.fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "bad inherited fd",
            ));
        }
        let dev = unsafe { File::from_raw_fd(handoff.fd) };
        // keep it from leaking into children again
        oscall::io::set_inheritable(handle(&dev), false)?;
        Ok(Mount {
            dev: Arc::new(dev),
            mountpoint: handoff.mountpoint.clone(),
            unmounted: AtomicBool::new(false),
        })
    }

    /// Mountpoint path.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Detach the filesystem. Safe to call more than once.
    pub fn unmount(&self) -> io::Result<()> {
        if self.unmounted.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        sys::detach(&self.mountpoint)
    }
}

impl Drop for Mount {
    fn drop(&mut self) {
        let _ = self.unmount();
    }
}

/// Whether this machine runs binaries of `archos` (always for its own
/// platform). For the 32-bit platforms of [`crate::ArchOs::compat`], a minimal
/// program is run to see: the kernel may lack 32-bit support
/// (`CONFIG_IA32_EMULATION`, `CONFIG_COMPAT`, or `ia32_emulation=0`), and
/// recent ARM cores can't run 32-bit code at all. `scratch` is a directory
/// for a temporary copy of it, used only if memory files can't be executed.
pub fn can_run(archos: crate::ArchOs, scratch: &Path) -> bool {
    if archos == crate::ArchOs::host() {
        return true;
    }
    crate::ArchOs::host().compat() == Some(archos)
        && crate::sys::probe_program(archos.arch).is_some_and(|p| crate::sys::runs(&p, scratch))
}

/// The program [`can_run`] runs to test for `arch`: a minimal static
/// 32-bit ELF executable that exits with status 0 (`None` for
/// architectures without one, i.e. other than [`crate::Arch::X86`] and
/// [`crate::Arch::Arm`]). Exposed so it can be checked on other machines
/// or under an emulator.
pub fn probe_program(arch: crate::Arch) -> Option<Vec<u8>> {
    crate::sys::probe_program(arch)
}

/// Serves a [`Db`] on a [`Mount`].
pub struct Server {
    db: Db,
    mount: Arc<Mount>,
    minor: AtomicU32,
    /// The kernel takes `ENOSYS` to OPEN as "nothing to open": it then
    /// stops sending OPEN/RELEASE and keeps its page cache across opens.
    /// OPENDIR is still answered: it is what refuses listing the root
    /// (a refused READDIR is ignored by some `ls`).
    no_open: AtomicBool,
    initialized: AtomicBool,
    /// Requests read and not answered yet, counted from before the read
    /// (so a request being read counts). The handover sets `stopping`,
    /// then waits for this to drop to zero: a worker increments it before
    /// checking `stopping` and reading, so either it sees `stopping` and
    /// reads nothing, or the handover waits for its request. Queued
    /// requests (see [`pool`]) count until answered.
    inflight: AtomicUsize,
    /// Set while handing over: workers stop reading requests.
    stopping: AtomicBool,
    /// Worker accounting, per-uid limits and queued requests.
    pool: Mutex<pool::Pool>,
    /// Signalled when the reader slot is free (idle workers wait on it)
    /// and when a worker exits.
    pool_cv: Condvar,
    /// Signalled to wake the workers waiting in `poll`.
    wake: File,
    /// When the last request was read, in milliseconds since `started`.
    last_request: AtomicU64,
    started: Instant,
}

/// Environment variables carrying a live mount to a new process. The fd
/// and mountpoint names match the Go daemon's.
const ENV_FD: &str = "APKG_FUSE_FD";
const ENV_MOUNTPOINT: &str = "APKG_MOUNT_POINT";
const ENV_STATE: &str = "APKG_FUSE_STATE";
const ENV_MINOR: &str = "APKG_FUSE_MINOR";

/// First inode number used after a handover whose inode state is missing
/// (e.g. from the Go daemon): far above anything the kernel may still hold.
const UNKNOWN_HANDOFF_INODE_BASE: u64 = 1 << 40;

/// A FUSE connection handed over by a previous process.
#[derive(Debug, Clone)]
pub struct Handoff {
    fd: i32,
    mountpoint: PathBuf,
    /// Inode allocation state file written by the previous process.
    state: Option<PathBuf>,
    /// Protocol minor negotiated by the previous process, if known.
    minor: Option<u32>,
}

impl Handoff {
    /// Mountpoint of the inherited mount.
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// Read (and remove from the environment) a handoff left by
    /// [`Server::graceful_exec`] or by the Go daemon's graceful restart.
    ///
    /// # Safety
    /// Modifies the process environment: call before spawning threads.
    pub unsafe fn from_env() -> Option<Handoff> {
        let fd = std::env::var(ENV_FD).ok();
        let mp = std::env::var_os(ENV_MOUNTPOINT);
        let state = std::env::var_os(ENV_STATE).map(PathBuf::from);
        let minor = std::env::var(ENV_MINOR).ok().and_then(|m| m.parse().ok());
        for k in [ENV_FD, ENV_MOUNTPOINT, ENV_STATE, ENV_MINOR] {
            unsafe { std::env::remove_var(k) };
        }
        let fd: i32 = fd?.parse().ok()?;
        Some(Handoff {
            fd,
            mountpoint: PathBuf::from(mp?),
            state,
            minor,
        })
    }
}

impl Server {
    /// Prepare a server; call [`Server::run`] to process requests.
    pub fn new(db: Db, mount: Mount) -> Arc<Server> {
        // Workers read with O_NONBLOCK under the gate (see `worker`).
        if let Err(e) =
            oscall::io::set_nonblocking(handle(&*mount.dev), true).map_err(io::Error::from)
        {
            crate::log!("apkgfs: cannot make /dev/fuse non-blocking: {e}");
        }
        let s = Arc::new(Server {
            db,
            mount: Arc::new(mount),
            minor: AtomicU32::new(0),
            no_open: AtomicBool::new(false),
            initialized: AtomicBool::new(false),
            inflight: AtomicUsize::new(0),
            stopping: AtomicBool::new(false),
            pool: Mutex::new(pool::Pool::new(1, MAX_WORKERS)),
            pool_cv: Condvar::new(),
            wake: sys::eventfd().expect("eventfd"),
            last_request: AtomicU64::new(0),
            started: Instant::now(),
        });
        // push ld.so.cache changes into the kernel page cache
        let weak = Arc::downgrade(&s);
        s.db.set_notify(Box::new(move |ino, off, data| {
            let Some(s) = weak.upgrade() else {
                return;
            };
            if IN_WORKER.get() {
                // Rebuilt while answering a request (unsigned images
                // changed): the invalidation waits for the page locks of
                // reads in flight, which may be this very request, or ones
                // queued behind it when every worker is busy: notifying
                // from here can deadlock. Invalidate from another thread
                // instead; the kernel reads the new contents on demand.
                let _ = std::thread::Builder::new()
                    .name("fuse-notify".into())
                    .spawn(move || s.notify_store(ino, off, &[]));
            } else {
                s.notify_store(ino, off, data);
            }
        }));
        s
    }

    /// Take over the mount handed over by a previous process (see
    /// [`Server::graceful_exec`] and [`Handoff::from_env`]): its inode
    /// numbering is restored into `db`, so the kernel's references stay
    /// valid, and requests are served at once (the INIT handshake already
    /// happened). Call before `db` is used to look anything up.
    pub fn adopt(db: Db, handoff: &Handoff) -> io::Result<Arc<Server>> {
        let state = handoff
            .state
            .as_ref()
            .map(|p| (p, std::fs::read_to_string(p)));
        match state {
            Some((p, Ok(text))) => {
                let _ = std::fs::remove_file(p);
                match db::InodeState::decode(&text) {
                    Some(st) => {
                        if let Err(e) = db.restore_inodes(&st) {
                            crate::log!("apkgfs: failed to restore inodes: {e}");
                        }
                        crate::log!(
                            "apkgfs: restored {} packages from previous process",
                            st.packages.len()
                        );
                    }
                    None => {
                        crate::log!("apkgfs: unreadable inode state, starting fresh numbering");
                        db.reserve_inodes(UNKNOWN_HANDOFF_INODE_BASE);
                    }
                }
            }
            _ => {
                crate::log!(
                    "apkgfs: no inode state from previous process, starting fresh numbering"
                );
                db.reserve_inodes(UNKNOWN_HANDOFF_INODE_BASE);
            }
        }
        let mount = Mount::inherited(handoff)?;
        Ok(Self::new_inherited(db, mount, handoff.minor))
    }

    /// Serve a connection inherited from a previous process: the kernel
    /// handshake (INIT) already happened, so requests are served at once.
    fn new_inherited(db: Db, mount: Mount, minor: Option<u32>) -> Arc<Server> {
        let s = Self::new(db, mount);
        let minor = minor.unwrap_or(28);
        s.minor.store(minor, Ordering::Release);
        // The INIT flags are not handed over, but a kernel speaking 7.29
        // (Linux 5.1) supports zero-message opens.
        s.no_open.store(minor >= 29, Ordering::Release);
        s.initialized.store(true, Ordering::Release);
        s
    }

    /// Replace this process with `exe`, handing it the live connection:
    /// in-flight requests are answered first, the inode allocation is saved
    /// to `state_file`, and the new process picks the mount up through the
    /// environment (see [`Handoff::from_env`]). Returns only on failure.
    pub fn graceful_exec(&self, exe: &Path, state_file: &Path) -> io::Error {
        use std::os::unix::process::CommandExt;
        let fd = self.mount.dev.as_raw_fd();
        let dev = handle(&*self.mount.dev);
        // Stop reading requests and wait for every request being answered.
        // Workers count a request in `inflight` from before they read it
        // until it is answered (queued ones included), so once it is zero
        // with `stopping` set no request is sitting unanswered in this
        // process, and none will be read.
        self.stopping.store(true, Ordering::SeqCst);
        let _ = (&self.wake).write(&1u64.to_ne_bytes());
        while self.inflight.load(Ordering::SeqCst) != 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        let resume = || {
            let _ = oscall::io::set_inheritable(dev, false);
            let _ = oscall::io::set_nonblocking(dev, true);
            let mut b = [0u8; 8];
            let _ = (&self.wake).read(&mut b);
            self.stopping.store(false, Ordering::SeqCst);
        };
        // the inode allocation is final now: no request can create packages
        if let Err(e) = std::fs::write(state_file, self.db.inode_state().encode()) {
            resume();
            return e;
        }
        // the next process may be the Go daemon, which reads blocking
        if let Err(e) = oscall::io::set_nonblocking(dev, false)
            .and_then(|_| oscall::io::set_inheritable(dev, true))
        {
            resume();
            return e.into();
        }
        crate::log!(
            "apkgfs: graceful exec to {} (fd={fd}, mount={})",
            exe.display(),
            self.mount.mountpoint.display()
        );
        let err = Command::new(exe)
            .args(std::env::args_os().skip(1))
            .env(ENV_FD, fd.to_string())
            .env(ENV_MOUNTPOINT, &self.mount.mountpoint)
            .env(ENV_STATE, state_file)
            .env(ENV_MINOR, self.minor.load(Ordering::Acquire).to_string())
            .exec();
        let _ = std::fs::remove_file(state_file);
        resume();
        err
    }

    /// Time since the kernel last sent a request (or since the server was
    /// created): how long the filesystem has been idle.
    pub fn idle_time(&self) -> Duration {
        let last = Duration::from_millis(self.last_request.load(Ordering::Relaxed));
        self.started.elapsed().saturating_sub(last)
    }

    /// The underlying mount.
    pub fn mount(&self) -> &Mount {
        &self.mount
    }

    /// Unmount; [`Server::run`] returns once the kernel closes the channel.
    pub fn unmount(&self) -> io::Result<()> {
        self.mount.unmount()
    }

    /// Process requests with `threads` workers until the filesystem is
    /// unmounted. More workers are started while every worker is busy, up
    /// to 64 (or `threads` if more), and leave after 10 s idle.
    pub fn run(self: &Arc<Self>, threads: usize) {
        let threads = threads.max(1);
        *self.pool.lock_or_recover() = pool::Pool::new(threads, MAX_WORKERS.max(threads));
        for i in 1..threads {
            let s = self.clone();
            if std::thread::Builder::new()
                .name(format!("fuse-{i}"))
                .spawn(move || s.worker(false))
                .is_err()
            {
                self.pool.lock_or_recover().exit();
            }
        }
        self.worker(false);
        IN_WORKER.set(false);
        // every worker leaves once the kernel closes the channel
        let mut p = self.pool.lock_or_recover();
        while p.threads() > 0 {
            p = self.pool_cv.wait(p).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Start one more worker, already counted by [`pool::Pool::admit`].
    fn spawn_worker(self: &Arc<Self>) {
        let s = self.clone();
        if std::thread::Builder::new()
            .name("fuse-x".into())
            .spawn(move || s.worker(true))
            .is_err()
        {
            self.pool.lock_or_recover().exit();
            self.pool_cv.notify_all();
        }
    }

    /// Wait until this worker may read requests: one worker at a time
    /// does, so a request wakes one thread, not every idle one. Meanwhile
    /// a queued request that may run is taken instead. An `extra` worker
    /// idle too long leaves.
    fn take_reader(&self, extra: bool) -> Turn {
        let mut p = self.pool.lock_or_recover();
        let since = Instant::now();
        loop {
            if let Some(job) = self.next_job(&mut p) {
                return Turn::Job(job);
            }
            if !p.reading {
                break;
            }
            if extra && since.elapsed() >= IDLE_EXIT && p.can_shrink() {
                p.exit();
                drop(p);
                self.pool_cv.notify_all();
                return Turn::Leave;
            }
            p.waiting += 1;
            let (g, _) = self
                .pool_cv
                .wait_timeout(p, IDLE_EXIT)
                .unwrap_or_else(|e| e.into_inner());
            p = g;
            p.waiting -= 1;
        }
        p.reading = true;
        Turn::Read
    }

    /// For an idle worker: the next queued request it may answer (see
    /// [`pool::Pool::next_job`]). If another one may run too, a worker
    /// waiting to read is woken to take it: usually the worker finishing
    /// a request of the same class and uid takes the next, but a slot may
    /// have freed for a uid other than the one taken.
    fn next_job(&self, p: &mut MutexGuard<'_, pool::Pool>) -> Option<pool::Job> {
        let job = p.next_job()?;
        if p.waiting > 0 && p.has_runnable() {
            self.pool_cv.notify_one();
        }
        Some(job)
    }

    /// Give the reader slot up (with the pool locked), waking a worker
    /// waiting for it.
    fn release_reader(&self, mut p: MutexGuard<'_, pool::Pool>) {
        p.reading = false;
        let wake = p.waiting > 0;
        drop(p);
        if wake {
            self.pool_cv.notify_one();
        }
    }

    /// Read one request into `buf`, as the reader. Requests are counted in
    /// `inflight` from before the read (see the field).
    fn read_request(&self, buf: &mut [u8], extra: bool) -> Fetched {
        if self.stopping.load(Ordering::SeqCst) {
            // a handover is under way: wait until it is over (exec, or
            // resumed after a failed exec)
            std::thread::sleep(Duration::from_millis(1));
            return Fetched::Again;
        }
        self.inflight.fetch_add(1, Ordering::SeqCst);
        if self.stopping.load(Ordering::SeqCst) {
            self.inflight.fetch_sub(1, Ordering::SeqCst);
            return Fetched::Again;
        }
        // Read first: under load a request is usually waiting, and the
        // poll is only needed when there is none.
        let err = match (&*self.mount.dev).read(buf) {
            Ok(n) => return Fetched::Got(n),
            Err(e) => e,
        };
        self.inflight.fetch_sub(1, Ordering::SeqCst);
        match err.raw_os_error() {
            Some(EAGAIN) => {}
            // ENOENT: the request was interrupted before we read it
            Some(ENOENT) | Some(EINTR) => return Fetched::Again,
            Some(ENODEV) => return Fetched::Exit,
            _ => {
                crate::log!("apkgfs: read from /dev/fuse failed: {err}");
                return Fetched::Exit;
            }
        }
        let (dev, wake) = (handle(&*self.mount.dev), handle(&self.wake));
        let mut fds = [
            poll_entry(&dev, Interest::READABLE),
            poll_entry(&wake, Interest::READABLE),
        ];
        // an extra worker reading wakes up now and then to see if it
        // should leave
        let timeout = extra.then_some(IDLE_EXIT);
        match oscall::event::poll(&mut fds, timeout).map_err(io::Error::from) {
            Ok(0) if extra => Fetched::Timeout,
            Ok(_) => Fetched::Again,
            Err(e) if e.raw_os_error() == Some(EINTR) => Fetched::Again,
            Err(e) => {
                crate::log!("apkgfs: poll on /dev/fuse failed: {e}");
                Fetched::Exit
            }
        }
    }

    fn worker(self: &Arc<Self>, extra: bool) {
        IN_WORKER.set(true);
        let mut buf = vec![0u8; BUF_SIZE];
        // a queued request this worker took when it finished the last one
        // (see `pool`)
        let mut next: Option<pool::Job> = None;
        loop {
            if let Some(job) = next.take() {
                if job.spawn {
                    self.spawn_worker();
                }
                next = match InHeader::parse(&job.req) {
                    Some(h) => self.serve(job.class, &h, &job.req),
                    // parsed before it was queued: never happens
                    None => {
                        self.inflight.fetch_sub(1, Ordering::SeqCst);
                        let mut p = self.pool.lock_or_recover();
                        p.finish(job.class, job.uid);
                        self.next_job(&mut p)
                    }
                };
                continue;
            }
            match self.take_reader(extra) {
                Turn::Read => {}
                Turn::Job(job) => {
                    next = Some(job);
                    continue;
                }
                Turn::Leave => return,
            }
            // Read until a request needs this worker; requests answered
            // at once (forgets, interrupts) or queued keep it reading.
            let (n, h, class) = loop {
                let n = match self.read_request(&mut buf, extra) {
                    Fetched::Got(n) => n,
                    Fetched::Again => continue,
                    Fetched::Timeout => {
                        let mut p = self.pool.lock_or_recover();
                        if !p.can_shrink() {
                            continue;
                        }
                        p.exit();
                        p.reading = false;
                        drop(p);
                        self.pool_cv.notify_all();
                        return;
                    }
                    Fetched::Exit => {
                        let mut p = self.pool.lock_or_recover();
                        p.exit();
                        p.reading = false;
                        drop(p);
                        // the next worker takes the slot and sees the
                        // same error, or sees it should stay
                        self.pool_cv.notify_all();
                        return;
                    }
                };
                self.last_request
                    .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
                let Some(h) = InHeader::parse(&buf[..n]) else {
                    self.inflight.fetch_sub(1, Ordering::SeqCst);
                    continue;
                };
                match h.opcode {
                    abi::FORGET | abi::BATCH_FORGET => {
                        self.inflight.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    abi::INTERRUPT => {
                        self.interrupt(&buf[abi::IN_HEADER_LEN.min(n)..n]);
                        self.inflight.fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    // the handshake and the end: nothing else is running
                    abi::INIT | abi::DESTROY => {
                        self.answer(&h, &buf[..n]);
                        if h.opcode == abi::DESTROY {
                            let mut p = self.pool.lock_or_recover();
                            p.exit();
                            p.reading = false;
                            drop(p);
                            self.pool_cv.notify_all();
                            return;
                        }
                        continue;
                    }
                    _ => {}
                }
                let class = self.classify(&h, &buf[abi::IN_HEADER_LEN.min(n)..n]);
                let mut p = self.pool.lock_or_recover();
                match p.admit(class, h.uid, &buf[..n]) {
                    pool::Admit::Run { spawn } => {
                        self.release_reader(p);
                        if spawn {
                            self.spawn_worker();
                        }
                        break (n, h, class);
                    }
                    // this uid has its share of workers: the request waits
                    // for one of them, and this worker reads on
                    pool::Admit::Queued => continue,
                }
            };
            next = self.serve(class, &h, &buf[..n]);
        }
    }

    /// The class of a request just read (see [`pool`]), without waiting
    /// for anything. Everything is first tried as local (in local-only
    /// mode when possible, see `serve`), but a name with the suffix of a
    /// platform whose database is not loaded yet, and an ioctl query
    /// naming such a platform: loading it goes through the network outside
    /// of local-only mode's reach.
    fn classify(&self, h: &InHeader, body: &[u8]) -> pool::Class {
        if h.opcode == abi::LOOKUP
            && h.nodeid == db::ROOT_INO
            && let Ok(name) = std::str::from_utf8(cstr(body))
            && let Some((_, ao)) = crate::ArchOs::split_suffix(name)
            && ao != self.db.archos()
            && !self.db.subs().contains(&ao)
        {
            return pool::Class::Remote;
        }
        // an apkg query naming a platform whose database is not loaded:
        // answering it loads (downloads) that database first
        if h.opcode == abi::IOCTL
            && let Some(cmd) = u32_at(body, 12)
            && matches!(
                (cmd & 0xff) as u8,
                crate::provides::IOC_PROVIDES
                    | crate::provides::IOC_LIST
                    | crate::provides::IOC_PACKAGES
            )
            && let Some(req) = body.get(32..).and_then(crate::provides::parse_request)
            && let Some(ao) = crate::ArchOs::parse(req.platform)
            && ao != self.db.archos()
            && !self.db.subs().contains(&ao)
        {
            return pool::Class::Remote;
        }
        pool::Class::Local
    }

    /// Whether `opcode` is answered in local-only mode first: those whose
    /// network use all goes through package files, where local-only mode
    /// gives up without remembering anything as failed. The others (ioctl
    /// queries may load databases) are answered as they come.
    fn local_first(opcode: u32) -> bool {
        matches!(
            opcode,
            abi::LOOKUP
                | abi::GETATTR
                | abi::READLINK
                | abi::OPEN
                | abi::READ
                | abi::OPENDIR
                | abi::READDIR
                | abi::READDIRPLUS
                | abi::ACCESS
        )
    }

    /// Answer `req` (header `h`, admitted to the `class` share), then
    /// give the worker back to the pool. A local request is answered in
    /// local-only mode: if it needs the network, it is deferred to the
    /// remote share instead (still counted in `inflight`).
    fn serve(&self, class: pool::Class, h: &InHeader, req: &[u8]) -> Option<pool::Job> {
        let mut class = class;
        if class == pool::Class::Local && Self::local_first(h.opcode) {
            match crate::remote::local_only(|| self.reply(h, req)) {
                Some(reply) => self.deliver(h, reply),
                None => {
                    let mut p = self.pool.lock_or_recover();
                    match p.defer(h.uid, req) {
                        pool::Admit::Queued => return self.next_job(&mut p),
                        // the queue is full: answered by this worker now
                        pool::Admit::Run { .. } => {
                            drop(p);
                            class = pool::Class::Remote;
                            self.answer(h, req);
                        }
                    }
                }
            }
        } else {
            self.answer(h, req);
        }
        let mut p = self.pool.lock_or_recover();
        p.finish(class, h.uid);
        self.next_job(&mut p)
    }

    /// INTERRUPT: a request still queued is answered `EINTR` at once and
    /// dropped (the caller was killed or interrupted). One being answered
    /// is left alone: its answer follows.
    fn interrupt(&self, body: &[u8]) {
        let Some(target) = u64_at(body, 0) else {
            return;
        };
        let req = self.pool.lock_or_recover().cancel(target);
        if req.is_some() {
            self.send(&abi::reply(target, -EINTR, &[]));
            self.inflight.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Answer the request `req` (header included) and count it answered.
    fn answer(&self, h: &InHeader, req: &[u8]) {
        let reply = self.reply(h, req);
        self.deliver(h, reply);
    }

    /// The reply to the request `req` (header included).
    fn reply(&self, h: &InHeader, req: &[u8]) -> Option<Vec<u8>> {
        let body = &req[abi::IN_HEADER_LEN.min(req.len())..];
        // A panic while answering (a bug, a package that trips the
        // squashfs reader) must still answer: the caller would otherwise
        // wait forever, unkillable. The worker goes on serving.
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.dispatch(h, body)))
            .unwrap_or_else(|_| {
                crate::log!(
                    "apkgfs: request {} on inode {} panicked, answered EIO",
                    h.opcode,
                    h.nodeid
                );
                Self::err(h, EIO)
            })
    }

    /// Send `reply` to the request `h` (if any) and count it answered.
    fn deliver(&self, h: &InHeader, reply: Option<Vec<u8>>) {
        if let Some(reply) = reply {
            self.send(&reply);
            if h.opcode == abi::READ {
                // keep the larger buffer for the next READ
                let old = READ_BUF.take();
                READ_BUF.set(if reply.capacity() >= old.capacity() {
                    reply
                } else {
                    old
                });
            }
        }
        self.inflight.fetch_sub(1, Ordering::SeqCst);
    }

    fn send(&self, msg: &[u8]) {
        if let Err(e) = (&*self.mount.dev).write(msg) {
            // ENOENT: the request was interrupted meanwhile
            if e.raw_os_error() != Some(ENOENT) {
                crate::log!("apkgfs: write to /dev/fuse failed: {e}");
            }
        }
    }

    fn notify_store(&self, ino: u64, off: u64, data: &[u8]) {
        if !self.initialized.load(Ordering::Acquire) {
            return;
        }
        // invalidate attributes (new size) and cached pages, then push data
        let mut inval = Out::new();
        inval.u64(ino).u64(0).u64(0);
        let _ = (&*self.mount.dev).write(&abi::reply(0, abi::NOTIFY_INVAL_INODE, &inval.0));
        if data.is_empty() {
            return;
        }
        let mut store = Out::new();
        store
            .u64(ino)
            .u64(off)
            .u32(data.len() as u32)
            .u32(0)
            .bytes(data);
        let _ = (&*self.mount.dev).write(&abi::reply(0, abi::NOTIFY_STORE, &store.0));
    }

    fn ok(h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        Some(abi::reply(h.unique, 0, body))
    }

    fn err(h: &InHeader, errno: i32) -> Option<Vec<u8>> {
        Some(abi::reply(h.unique, -errno, &[]))
    }

    fn dispatch(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        match h.opcode {
            abi::INIT => self.init(h, body),
            abi::DESTROY => Self::ok(h, &[]),
            abi::FORGET | abi::BATCH_FORGET | abi::INTERRUPT => None,
            _ if !self.initialized.load(Ordering::Acquire) => Self::err(h, EPROTO),
            abi::LOOKUP => self.lookup(h, body),
            abi::GETATTR => self.getattr(h),
            abi::READLINK => self.readlink(h),
            abi::OPEN => self.open(h, body),
            abi::READ => self.read(h, body),
            abi::OPENDIR => self.opendir(h),
            abi::READDIR => self.readdir(h, body, false),
            abi::READDIRPLUS => self.readdir(h, body, true),
            abi::RELEASE | abi::RELEASEDIR | abi::FSYNC | abi::FSYNCDIR => Self::ok(h, &[]),
            // nothing to flush: the kernel stops sending FLUSH on close
            abi::FLUSH => Self::err(h, ENOSYS),
            abi::STATFS => self.statfs(h),
            abi::ACCESS => self.access(h, body),
            abi::IOCTL => self.ioctl(h, body),
            abi::SETATTR
            | abi::SYMLINK
            | abi::MKNOD
            | abi::MKDIR
            | abi::UNLINK
            | abi::RMDIR
            | abi::RENAME
            | abi::RENAME2
            | abi::LINK
            | abi::WRITE
            | abi::CREATE
            | abi::SETXATTR
            | abi::REMOVEXATTR
            | abi::FALLOCATE
            | abi::COPY_FILE_RANGE => Self::err(h, EROFS),
            _ => Self::err(h, ENOSYS),
        }
    }

    /// The apkg queries (see [`crate::provides`]), on any inode. Only
    /// "restricted" ioctls reach a FUSE filesystem: the kernel copies in
    /// and out exactly the size encoded in the request number.
    fn ioctl(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        // struct fuse_ioctl_in: fh, flags, cmd, arg, in_size, out_size
        let (Some(cmd), Some(in_size), Some(out_size)) =
            (u32_at(body, 12), u32_at(body, 24), u32_at(body, 28))
        else {
            return Self::err(h, EINVAL);
        };
        let Some(input) = body.get(32..32 + in_size as usize) else {
            return Self::err(h, EINVAL);
        };
        match crate::provides::handle_ioctl(&self.db, cmd, input, out_size as usize) {
            Ok(data) => {
                // struct fuse_ioctl_out: result, flags, in_iovs, out_iovs
                let mut out = Out::new();
                out.u32(0).u32(0).u32(0).u32(0).bytes(&data);
                Self::ok(h, &out.0)
            }
            Err(errno) => Self::err(h, errno),
        }
    }

    fn init(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        let (Some(major), Some(minor), Some(readahead), Some(flags)) = (
            u32_at(body, 0),
            u32_at(body, 4),
            u32_at(body, 8),
            u32_at(body, 12),
        ) else {
            return Self::err(h, EINVAL);
        };
        if major < abi::KERNEL_VERSION {
            crate::log!("apkgfs: unsupported kernel FUSE protocol {major}.{minor}");
            return Self::err(h, EPROTO);
        }
        let mut out = Out::new();
        if major > abi::KERNEL_VERSION {
            // ask the kernel to retry with our major version
            out.u32(abi::KERNEL_VERSION)
                .u32(abi::KERNEL_MINOR_VERSION)
                .u32(0)
                .u32(0);
            out.0.resize(24, 0);
            return Self::ok(h, &out.0);
        }
        let minor = minor.min(abi::KERNEL_MINOR_VERSION);
        self.minor.store(minor, Ordering::Release);
        let want = abi::ASYNC_READ
            | abi::BIG_WRITES
            | abi::DO_READDIRPLUS
            | abi::READDIRPLUS_AUTO
            | abi::PARALLEL_DIROPS
            | abi::MAX_PAGES
            | abi::CACHE_SYMLINKS;
        // Read-only and immutable: opening needs no round trip. The mount is
        // read-only (the kernel refuses opens for writing) and only regular
        // files reach OPEN; permissions are checked as before (by nobody:
        // no `default_permissions`, and OPEN never checked them).
        self.no_open
            .store(flags & abi::NO_OPEN_SUPPORT != 0, Ordering::Release);
        out.u32(abi::KERNEL_VERSION)
            .u32(minor)
            .u32(readahead)
            .u32(flags & want);
        out.u16(MAX_BACKGROUND).u16(CONGESTION_THRESHOLD);
        out.u32(MAX_WRITE); // max_write
        out.u32(1); // time_gran
        out.u16((MAX_IO / 4096) as u16).u16(0); // max_pages, map_alignment
        out.0.resize(64, 0);
        if minor < 23 {
            out.0.truncate(24);
        }
        self.initialized.store(true, Ordering::Release);
        Self::ok(h, &out.0)
    }

    fn node_attr(&self, ino: u64, node: &Node) -> Result<FileAttr, Error> {
        Ok(match node {
            Node::Root => FileAttr {
                ino,
                size: 4096,
                blocks: 1,
                mode: 0o040555,
                nlink: 1,
                blksize: 4096,
                ..Default::default()
            },
            Node::LdsoCache => {
                let n = self.db.ldso_cache().len() as u64;
                FileAttr {
                    ino,
                    size: n,
                    blocks: n.div_ceil(512),
                    mode: 0o100444,
                    nlink: 1,
                    blksize: 4096,
                    ..Default::default()
                }
            }
            Node::PackageLink(p) => FileAttr {
                ino,
                size: p.name().len() as u64,
                blocks: 1,
                mode: 0o120777,
                nlink: 1,
                blksize: 4096,
                ..Default::default()
            },
            Node::InPackage(p, local) => {
                let a = p.node_attr(*local)?;
                FileAttr {
                    ino,
                    size: a.size,
                    blocks: a.size.div_ceil(512),
                    mtime: u64::from(a.mtime),
                    mode: a.mode(),
                    nlink: if a.kind == FileKind::Dir { 2 } else { 1 },
                    uid: a.uid,
                    gid: a.gid,
                    rdev: 0,
                    blksize: 4096,
                }
            }
        })
    }

    /// How long the kernel may cache the attributes of `node`.
    fn attr_ttl(node: &Node) -> u64 {
        match node {
            // changes with database updates and unsigned images (the
            // kernel is also told when it is rebuilt)
            Node::LdsoCache => ROOT_TTL,
            // a package link inode always points to the same package
            Node::Root | Node::PackageLink(_) | Node::InPackage(..) => PKG_TTL,
        }
    }

    fn errno(e: &Error) -> i32 {
        match e.errno() {
            0 => EIO,
            n => n,
        }
    }

    fn lookup(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        let name = cstr(body);
        let Ok(name) = std::str::from_utf8(name) else {
            return Self::err(h, ENOENT);
        };
        // A missing name is answered as a negative entry (node 0) with a
        // timeout, which the kernel caches, unlike ENOENT: the dynamic
        // loader probes many missing paths.
        let (res, entry_ttl, negative_ttl) = match self.db.node(h.nodeid) {
            Ok(Node::Root) => (
                self.db.lookup(name).map(|l| Db::lookup_ino(&l)),
                ROOT_TTL,
                ROOT_NEGATIVE_TTL,
            ),
            Ok(Node::InPackage(p, local)) => {
                let r = p.node_lookup(local, name).map(|a| p_ino(&p, a.ino));
                // cache the miss only if the directory could be listed, not
                // when the package failed to open
                let neg = match &r {
                    Err(e) if Self::errno(e) == ENOENT && p.node_readdir(local).is_ok() => PKG_TTL,
                    _ => 0,
                };
                (r, PKG_TTL, neg)
            }
            Ok(_) => return Self::err(h, ENOTDIR),
            Err(e) => (Err(e), 0, 0),
        };
        let ino = match res {
            Ok(i) => i,
            Err(e) if negative_ttl > 0 && Self::errno(&e) == ENOENT => {
                let mut out = Out::new();
                out.entry(0, &FileAttr::default(), negative_ttl, 0);
                return Self::ok(h, &out.0);
            }
            Err(e) => return Self::err(h, Self::errno(&e)),
        };
        match self
            .db
            .node(ino)
            .and_then(|n| Ok((self.node_attr(ino, &n)?, Self::attr_ttl(&n))))
        {
            Ok((a, attr_ttl)) => {
                let mut out = Out::new();
                out.entry(ino, &a, entry_ttl, attr_ttl);
                Self::ok(h, &out.0)
            }
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }

    fn getattr(&self, h: &InHeader) -> Option<Vec<u8>> {
        match self
            .db
            .node(h.nodeid)
            .and_then(|n| Ok((self.node_attr(h.nodeid, &n)?, Self::attr_ttl(&n))))
        {
            Ok((a, ttl)) => {
                let mut out = Out::new();
                out.u64(ttl).u32(0).u32(0).attr(&a);
                Self::ok(h, &out.0)
            }
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }

    fn readlink(&self, h: &InHeader) -> Option<Vec<u8>> {
        match self.db.node(h.nodeid) {
            Ok(Node::PackageLink(p)) => Self::ok(h, p.name().as_bytes()),
            Ok(Node::InPackage(p, local)) => match p.node_readlink(local) {
                Ok(t) => Self::ok(h, t.as_bytes()),
                Err(e) => Self::err(h, Self::errno(&e)),
            },
            Ok(_) => Self::err(h, EINVAL),
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }

    fn open(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        const O_ACCMODE: u32 = 3;
        if self.no_open.load(Ordering::Acquire) {
            // zero-message opens from now on, with FOPEN_KEEP_CACHE
            return Self::err(h, ENOSYS);
        }
        if u32_at(body, 0).unwrap_or(0) & O_ACCMODE != 0 {
            return Self::err(h, EROFS);
        }
        let ok = match self.db.node(h.nodeid) {
            Ok(Node::LdsoCache) => true,
            Ok(Node::InPackage(p, local)) => match p.node_attr(local) {
                Ok(a) => a.kind == FileKind::File,
                Err(e) => return Self::err(h, Self::errno(&e)),
            },
            Ok(_) => false,
            Err(e) => return Self::err(h, Self::errno(&e)),
        };
        if !ok {
            return Self::err(h, EINVAL);
        }
        // contents never change: let the kernel keep its page cache
        let mut out = Out::new();
        out.u64(0).u32(abi::FOPEN_KEEP_CACHE).u32(0);
        Self::ok(h, &out.0)
    }

    fn read(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        let (Some(off), Some(size)) = (u64_at(body, 8), u32_at(body, 16)) else {
            return Self::err(h, EINVAL);
        };
        // Answer the full size even above MAX_IO: a mount taken over from
        // another process may have negotiated larger reads, and a short
        // read means end of file to the kernel.
        let size = size.min(READ_CAP) as usize;
        match self.db.node(h.nodeid) {
            Ok(Node::LdsoCache) => {
                let d = self.db.ldso_cache();
                let start = (off as usize).min(d.len());
                let end = start.saturating_add(size).min(d.len());
                Self::ok(h, &d[start..end])
            }
            Ok(Node::InPackage(p, local)) => {
                // read straight into the reply, after its header, reusing
                // this worker's previous reply buffer
                const H: usize = abi::OUT_HEADER_LEN;
                let mut msg = READ_BUF.take();
                msg.resize(H + size, 0);
                match p.node_read(local, off, &mut msg[H..]) {
                    Ok(n) => {
                        msg.truncate(H + n);
                        abi::set_header(&mut msg, h.unique, 0);
                        Some(msg)
                    }
                    Err(e) => Self::err(h, Self::errno(&e)),
                }
            }
            Ok(_) => Self::err(h, EINVAL),
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }

    fn opendir(&self, h: &InHeader) -> Option<Vec<u8>> {
        match self.db.node(h.nodeid) {
            // The package root opens, for the ioctl queries, but cannot be
            // listed: READDIR refuses it.
            Ok(Node::Root) => {
                let mut out = Out::new();
                out.u64(0).u32(0).u32(0);
                Self::ok(h, &out.0)
            }
            Ok(Node::InPackage(p, local)) => match p.node_attr(local) {
                Ok(a) if a.kind == FileKind::Dir => {
                    let mut out = Out::new();
                    out.u64(0)
                        .u32(abi::FOPEN_KEEP_CACHE | abi::FOPEN_CACHE_DIR)
                        .u32(0);
                    Self::ok(h, &out.0)
                }
                Ok(_) => Self::err(h, ENOTDIR),
                Err(e) => Self::err(h, Self::errno(&e)),
            },
            Ok(_) => Self::err(h, ENOTDIR),
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }

    fn readdir(&self, h: &InHeader, body: &[u8], plus: bool) -> Option<Vec<u8>> {
        let (Some(offset), Some(size)) = (u64_at(body, 8), u32_at(body, 16)) else {
            return Self::err(h, EINVAL);
        };
        let (p, local) = match self.db.node(h.nodeid) {
            Ok(Node::InPackage(p, local)) => (p, local),
            Ok(Node::Root) => return Self::err(h, EPERM),
            Ok(_) => return Self::err(h, ENOTDIR),
            Err(e) => return Self::err(h, Self::errno(&e)),
        };
        let list = match p.node_readdir(local) {
            Ok(l) => l,
            Err(e) => return Self::err(h, Self::errno(&e)),
        };
        let size = size as usize;
        let mut out = Out::new();
        // entries: 0 = ".", 1 = "..", then the listing; `off` is the index
        // of the next entry
        let total = list.len() + 2;
        let mut idx = offset as usize;
        while idx < total {
            let (name, ino, typ): (&[u8], u64, u32) = match idx {
                0 => (b".", h.nodeid, FileKind::Dir.dirent_type()),
                1 => (b"..", 0, FileKind::Dir.dirent_type()),
                i => {
                    let e = &list[i - 2];
                    (e.name.as_bytes(), p_ino(&p, e.ino), e.kind.dirent_type())
                }
            };
            let need = if plus {
                abi::direntplus_size(name.len())
            } else {
                abi::dirent_size(name.len())
            };
            if out.0.len() + need > size {
                break;
            }
            if plus {
                if idx < 2 {
                    // no entry for . and ..: the kernel skips nodeid 0
                    out.entry(0, &FileAttr::default(), 0, 0);
                } else {
                    let a = match self.db.node(ino).and_then(|n| self.node_attr(ino, &n)) {
                        Ok(a) => a,
                        Err(e) => return Self::err(h, Self::errno(&e)),
                    };
                    out.entry(ino, &a, PKG_TTL, PKG_TTL);
                }
            }
            out.dirent(if idx == 1 { 1 } else { ino }, idx as u64 + 1, typ, name);
            idx += 1;
        }
        Self::ok(h, &out.0)
    }

    fn statfs(&self, h: &InHeader) -> Option<Vec<u8>> {
        let mut out = Out::new();
        let files = self.db.inodes_allocated();
        out.u64(files).u64(0).u64(0).u64(files).u64(0); // blocks, bfree, bavail, files, ffree
        out.u32(4096).u32(255).u32(4096).u32(0); // bsize, namelen, frsize, padding
        out.0.resize(80, 0);
        Self::ok(h, &out.0)
    }

    fn access(&self, h: &InHeader, body: &[u8]) -> Option<Vec<u8>> {
        const W_OK: u32 = 2;
        const X_OK: u32 = 1;
        let mask = u32_at(body, 0).unwrap_or(0);
        if mask & W_OK != 0 {
            return Self::err(h, EROFS);
        }
        if h.uid == 0 {
            return Self::ok(h, &[]);
        }
        match self
            .db
            .node(h.nodeid)
            .and_then(|n| self.node_attr(h.nodeid, &n))
        {
            Ok(a) if mask & X_OK != 0 && a.mode & 0o111 == 0 => Self::err(h, EACCES),
            Ok(_) => Self::ok(h, &[]),
            Err(e) => Self::err(h, Self::errno(&e)),
        }
    }
}

/// Outcome of [`Server::take_reader`].
enum Turn {
    /// This worker is the reader.
    Read,
    /// A queued request to answer (counted in the pool).
    Job(pool::Job),
    /// An extra worker idle too long: leave (counted out of the pool).
    Leave,
}

/// Outcome of [`Server::read_request`].
enum Fetched {
    /// A request of this length is in the buffer (counted in `inflight`).
    Got(usize),
    /// Nothing read: try again.
    Again,
    /// Nothing to read for [`IDLE_EXIT`]: an extra worker may leave.
    Timeout,
    /// The connection is gone (unmounted) or broken: leave.
    Exit,
}

/// Worker accounting: how many workers there are and what they do, and
/// how many requests of each uid they are answering.
///
/// Requests that wait for the network (a package block or hash table not
/// in the cache, a database download) hold a worker for up to tens of
/// seconds, so workers are added while every one is busy, up to `max`.
///
/// Requests are of two classes. A local one is first tried in local-only
/// mode (see [`crate::remote::local_only`]): most are answered from the
/// cache at once. One that turns out to need the network is deferred: it
/// becomes a remote request, queued and answered again where waiting is
/// fine. Remote requests have their own share of the workers, at most
/// `remote_cap` (half of `max`), a single uid at most `remote_uid_cap`
/// (3/4 of that) of them: however many requests wait for downloads, half
/// of the workers stay for requests answered from the cache, those of the
/// same uid included.
///
/// A single uid may also occupy at most `uid_cap` (3/4) of the workers
/// with local requests: further requests of that uid are queued, so the
/// last quarter stays free for everyone else.
///
/// Queued requests (of both classes) are bounded in number and bytes;
/// past that they are answered at once, over the caps, rather than
/// refused (the workers stay bounded by `max`). A worker that finishes a
/// request takes the next runnable queued one, local ones first, before
/// reading new requests: every queued request becomes runnable when a
/// worker of its class and uid finishes, and that worker takes it (or
/// another one runnable).
mod pool {
    use std::collections::{HashMap, VecDeque};

    /// Most requests waiting for a worker.
    const MAX_QUEUED: usize = 4096;
    /// Most bytes of requests waiting.
    const MAX_QUEUED_BYTES: usize = 16 << 20;

    /// Kind of request, for the worker shares.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Class {
        /// Expected to be answered from local data.
        Local,
        /// May wait for the network.
        Remote,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum Admit {
        /// Answer it now; `spawn`: start a worker (already counted), as
        /// none is left to read requests.
        Run { spawn: bool },
        /// Queued (copied): it is returned by [`Pool::next_job`] later.
        Queued,
    }

    /// A queued request a worker took (see [`Pool::next_job`]).
    #[derive(Debug, PartialEq, Eq)]
    pub struct Job {
        pub class: Class,
        pub uid: u32,
        pub req: Vec<u8>,
        /// Start a worker (already counted), as none is left to read
        /// requests.
        pub spawn: bool,
    }

    /// Requests of one class: being answered and waiting, by uid.
    #[derive(Debug, Default)]
    struct Share {
        busy: HashMap<u32, usize>,
        total: usize,
        queue: HashMap<u32, VecDeque<Vec<u8>>>,
    }

    impl Share {
        fn busy(&self, uid: u32) -> usize {
            self.busy.get(&uid).copied().unwrap_or(0)
        }

        fn start(&mut self, uid: u32) {
            *self.busy.entry(uid).or_insert(0) += 1;
            self.total += 1;
        }

        fn end(&mut self, uid: u32) {
            if let Some(b) = self.busy.get_mut(&uid) {
                *b -= 1;
                if *b == 0 {
                    self.busy.remove(&uid);
                }
                self.total -= 1;
            }
        }

        /// The next queued request of a uid below `uid_cap`, if `total`
        /// is below `cap`: of the uid with the fewest requests being
        /// answered, so uids share fairly.
        fn pop(&mut self, cap: usize, uid_cap: usize) -> Option<(u32, Vec<u8>)> {
            if self.total >= cap {
                return None;
            }
            let uid = self
                .queue
                .keys()
                .map(|&uid| (self.busy(uid), uid))
                .filter(|&(busy, _)| busy < uid_cap)
                .min()?
                .1;
            let q = self.queue.get_mut(&uid)?;
            let req = q.pop_front()?;
            if q.is_empty() {
                self.queue.remove(&uid);
            }
            Some((uid, req))
        }

        /// Whether [`Share::pop`] would return a request.
        fn runnable(&self, cap: usize, uid_cap: usize) -> bool {
            self.total < cap && self.queue.keys().any(|&uid| self.busy(uid) < uid_cap)
        }

        fn cancel(&mut self, unique: u64) -> Option<Vec<u8>> {
            let (uid, i) = self.queue.iter().find_map(|(uid, q)| {
                q.iter()
                    .position(|r| super::u64_at(r, 8) == Some(unique))
                    .map(|i| (*uid, i))
            })?;
            let q = self.queue.get_mut(&uid)?;
            let req = q.remove(i)?;
            if q.is_empty() {
                self.queue.remove(&uid);
            }
            Some(req)
        }
    }

    #[derive(Debug)]
    pub struct Pool {
        /// Workers that stay when idle.
        base: usize,
        max: usize,
        uid_cap: usize,
        remote_cap: usize,
        remote_uid_cap: usize,
        threads: usize,
        /// Workers not answering a request.
        idle: usize,
        /// A worker is reading requests (only one does at a time).
        pub reading: bool,
        /// Idle workers waiting to read.
        pub waiting: usize,
        local: Share,
        remote: Share,
        queued: usize,
        queued_bytes: usize,
    }

    impl Pool {
        pub fn new(base: usize, max: usize) -> Pool {
            let max = max.max(base).max(1);
            let remote_cap = (max / 2).max(1);
            Pool {
                base,
                max,
                uid_cap: (max * 3 / 4).max(1),
                remote_cap,
                remote_uid_cap: (remote_cap * 3 / 4).max(1),
                threads: base,
                idle: base,
                reading: false,
                waiting: 0,
                local: Share::default(),
                remote: Share::default(),
                queued: 0,
                queued_bytes: 0,
            }
        }

        pub fn threads(&self) -> usize {
            self.threads
        }

        /// Whether an idle worker may leave: one started beyond the base
        /// count, and not the last idle one (it would leave nobody to read
        /// requests while the others wait for downloads).
        pub fn can_shrink(&self) -> bool {
            self.threads > self.base && self.idle > 1
        }

        /// An idle worker leaves (or failed to start).
        pub fn exit(&mut self) {
            self.threads -= 1;
            self.idle -= 1;
        }

        /// The share of `class`, and its caps (total, per uid).
        fn share(&mut self, class: Class) -> (&mut Share, usize, usize) {
            match class {
                Class::Local => (&mut self.local, usize::MAX, self.uid_cap),
                Class::Remote => (&mut self.remote, self.remote_cap, self.remote_uid_cap),
            }
        }

        /// Whether `req` may be queued (within the bounds).
        fn can_queue(&self, req: &[u8]) -> bool {
            self.queued < MAX_QUEUED && self.queued_bytes + req.len() <= MAX_QUEUED_BYTES
        }

        fn push(&mut self, class: Class, uid: u32, req: &[u8]) {
            self.queued += 1;
            self.queued_bytes += req.len();
            let (share, _, _) = self.share(class);
            share.queue.entry(uid).or_default().push_back(req.to_vec());
        }

        /// An idle worker starts a request: whether to start another.
        fn take_worker(&mut self) -> bool {
            self.idle -= 1;
            let spawn = self.idle == 0 && self.threads < self.max;
            if spawn {
                self.threads += 1;
                self.idle += 1;
            }
            spawn
        }

        /// An idle worker read `req`, a request of `uid` and `class`:
        /// answer it now, or queue it if its share is used up.
        pub fn admit(&mut self, class: Class, uid: u32, req: &[u8]) -> Admit {
            let (share, cap, uid_cap) = self.share(class);
            let full = share.total >= cap || share.busy(uid) >= uid_cap;
            if full && self.can_queue(req) {
                self.push(class, uid, req);
                return Admit::Queued;
            }
            self.share(class).0.start(uid);
            Admit::Run {
                spawn: self.take_worker(),
            }
        }

        /// A worker answered a request of `uid` and `class`: it is idle.
        pub fn finish(&mut self, class: Class, uid: u32) {
            self.share(class).0.end(uid);
            self.idle += 1;
        }

        /// A worker answering the local request `req` of `uid` found it
        /// needs the network: it becomes a remote request, queued (the
        /// worker is idle), or answered now by this worker if the queue is
        /// full (`Run`, never with `spawn`).
        pub fn defer(&mut self, uid: u32, req: &[u8]) -> Admit {
            self.local.end(uid);
            if self.can_queue(req) {
                self.push(Class::Remote, uid, req);
                self.idle += 1;
                return Admit::Queued;
            }
            self.remote.start(uid);
            Admit::Run { spawn: false }
        }

        /// For an idle worker: the next queued request that its share
        /// lets run, local ones first.
        pub fn next_job(&mut self) -> Option<Job> {
            if self.queued == 0 {
                return None;
            }
            let (class, (uid, req)) = match self.local.pop(usize::MAX, self.uid_cap) {
                Some(j) => (Class::Local, j),
                None => (
                    Class::Remote,
                    self.remote.pop(self.remote_cap, self.remote_uid_cap)?,
                ),
            };
            self.queued -= 1;
            self.queued_bytes -= req.len();
            self.share(class).0.start(uid);
            Some(Job {
                class,
                uid,
                req,
                spawn: self.take_worker(),
            })
        }

        /// Whether [`Pool::next_job`] would return a request.
        pub fn has_runnable(&self) -> bool {
            self.queued > 0
                && (self.local.runnable(usize::MAX, self.uid_cap)
                    || self.remote.runnable(self.remote_cap, self.remote_uid_cap))
        }

        /// Remove the queued request `unique` (interrupted), if queued.
        pub fn cancel(&mut self, unique: u64) -> Option<Vec<u8>> {
            let req = self
                .local
                .cancel(unique)
                .or_else(|| self.remote.cancel(unique))?;
            self.queued -= 1;
            self.queued_bytes -= req.len();
            Some(req)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn req(unique: u64) -> Vec<u8> {
            let mut r = vec![0u8; 40];
            r[8..16].copy_from_slice(&unique.to_ne_bytes());
            r
        }

        fn job(class: Class, uid: u32, unique: u64) -> Option<Job> {
            Some(Job {
                class,
                uid,
                req: req(unique),
                spawn: false,
            })
        }

        use Class::{Local, Remote};

        #[test]
        fn grows_when_every_worker_is_busy() {
            let mut p = Pool::new(2, 4);
            assert_eq!(p.admit(Local, 1, &req(1)), Admit::Run { spawn: false });
            // the last idle worker takes a request: one more is started
            assert_eq!(p.admit(Local, 2, &req(2)), Admit::Run { spawn: true });
            assert_eq!(p.threads(), 3);
            assert_eq!(p.admit(Local, 3, &req(3)), Admit::Run { spawn: true });
            assert_eq!(p.threads(), 4);
            // at the cap: no more workers
            assert_eq!(p.admit(Local, 4, &req(4)), Admit::Run { spawn: false });
            assert_eq!(p.threads(), 4);
            for uid in 1..=3 {
                p.finish(Local, uid);
                assert_eq!(p.next_job(), None);
            }
            // the extra workers may leave, the base ones stay
            assert!(p.can_shrink());
            p.exit();
            assert!(p.can_shrink());
            p.exit();
            assert!(!p.can_shrink());
            assert_eq!((p.threads(), p.idle), (2, 1));
            p.finish(Local, 4);
            assert!(p.local.busy.is_empty());
            assert_eq!(p.local.total, 0);
        }

        #[test]
        fn the_last_idle_worker_stays() {
            let mut p = Pool::new(1, 3);
            assert_eq!(p.admit(Local, 1, &req(1)), Admit::Run { spawn: true });
            // the extra worker is the only one left to read requests
            assert!(!p.can_shrink());
            p.finish(Local, 1);
            assert!(p.can_shrink());
        }

        #[test]
        fn one_uid_gets_three_quarters() {
            let mut p = Pool::new(8, 8);
            assert_eq!(p.uid_cap, 6);
            for i in 0..6 {
                assert!(matches!(p.admit(Local, 1000, &req(i)), Admit::Run { .. }));
            }
            // the uid's next requests wait, other uids still get workers
            assert_eq!(p.admit(Local, 1000, &req(6)), Admit::Queued);
            assert_eq!(p.admit(Local, 1000, &req(7)), Admit::Queued);
            assert!(matches!(p.admit(Local, 0, &req(8)), Admit::Run { .. }));
            assert!(matches!(p.admit(Local, 1001, &req(9)), Admit::Run { .. }));
            assert_eq!(p.idle, 0);
            // another uid finishing leaves the queue alone: uid 1000 is
            // still at its cap
            p.finish(Local, 0);
            assert_eq!(p.next_job(), None);
            // a worker of uid 1000 finishing takes its queued requests, in order
            p.finish(Local, 1000);
            assert_eq!(p.next_job(), job(Local, 1000, 6));
            p.finish(Local, 1000);
            assert_eq!(p.next_job(), job(Local, 1000, 7));
            p.finish(Local, 1000);
            assert_eq!(p.next_job(), None);
            assert_eq!(p.idle, 2);
            assert_eq!((p.queued, p.queued_bytes), (0, 0));
            assert!(p.local.queue.is_empty());
        }

        #[test]
        fn queue_is_bounded() {
            let mut p = Pool::new(2, 2);
            assert!(matches!(p.admit(Local, 5, &req(0)), Admit::Run { .. }));
            for i in 1..=MAX_QUEUED as u64 {
                assert_eq!(p.admit(Local, 5, &req(i)), Admit::Queued);
            }
            // full: answered at once, over the cap
            assert_eq!(p.admit(Local, 5, &req(99999)), Admit::Run { spawn: false });
            assert_eq!(p.local.busy[&5], 2);
            // a deferred request too, as a remote one
            assert_eq!(p.defer(5, &req(99999)), Admit::Run { spawn: false });
            assert_eq!((p.local.busy[&5], p.remote.busy[&5]), (1, 1));
            let big = vec![0u8; MAX_QUEUED_BYTES + 1];
            let mut p = Pool::new(2, 2);
            assert!(matches!(p.admit(Local, 5, &req(0)), Admit::Run { .. }));
            assert!(matches!(p.admit(Local, 5, &big), Admit::Run { .. }));
        }

        #[test]
        fn interrupted_requests_leave_the_queue() {
            let mut p = Pool::new(1, 1);
            assert!(matches!(p.admit(Local, 7, &req(1)), Admit::Run { .. }));
            assert_eq!(p.admit(Local, 7, &req(2)), Admit::Queued);
            assert_eq!(p.admit(Local, 7, &req(3)), Admit::Queued);
            assert_eq!(p.cancel(1), None); // being answered, not queued
            assert_eq!(p.cancel(2), Some(req(2)));
            assert_eq!(p.cancel(2), None);
            // deferred requests can be interrupted too
            assert_eq!(p.defer(7, &req(1)), Admit::Queued);
            assert_eq!(p.cancel(1), Some(req(1)));
            assert_eq!(p.next_job(), job(Local, 7, 3));
            p.finish(Local, 7);
            assert_eq!(p.next_job(), None);
            assert_eq!((p.queued, p.queued_bytes, p.idle), (0, 0, 1));
        }

        /// Requests waiting for downloads hold at most half of the
        /// workers: the same uid's local requests still run.
        #[test]
        fn local_requests_run_while_remote_ones_wait() {
            let mut p = Pool::new(4, 16);
            assert_eq!((p.remote_cap, p.remote_uid_cap), (8, 6));
            // uid 0 reads 40 files not in the cache: each is tried
            // locally, deferred, and taken by a worker as a remote request
            let mut running = 0;
            for i in 0..40 {
                assert!(matches!(p.admit(Local, 0, &req(i)), Admit::Run { .. }));
                assert_eq!(p.defer(0, &req(i)), Admit::Queued);
                if let Some(j) = p.next_job() {
                    assert_eq!((j.class, j.uid), (Remote, 0));
                    running += 1;
                }
            }
            // 6 of them wait for the network, the others are queued
            assert_eq!((running, p.remote.total), (6, 6));
            assert_eq!(p.queued, 34);
            // its cached reads still get workers, many at once
            for i in 100..110 {
                assert!(matches!(p.admit(Local, 0, &req(i)), Admit::Run { .. }));
            }
            assert!(p.threads() <= 16);
            for _ in 100..110 {
                p.finish(Local, 0);
                // nothing else runnable: the remote share of uid 0 is full
                assert_eq!(p.next_job(), None);
            }
            // another uid's remote requests get the rest of the share
            for i in 200..202 {
                assert!(matches!(p.admit(Remote, 1, &req(i)), Admit::Run { .. }));
            }
            assert_eq!(p.admit(Remote, 1, &req(202)), Admit::Queued);
            assert_eq!(p.remote.total, 8);
            // a download done: the uid with the fewest running goes first
            assert!(!p.has_runnable());
            p.finish(Remote, 0);
            assert!(p.has_runnable());
            assert_eq!(p.next_job(), job(Remote, 1, 202));
            assert!(!p.has_runnable());
            p.finish(Remote, 0);
            // uid 0's queued requests may run again: a second worker
            // would be woken for them
            assert!(p.has_runnable());
            assert_eq!(p.next_job(), job(Remote, 0, 6));
        }

        #[test]
        fn local_jobs_come_first() {
            let mut p = Pool::new(2, 2);
            // uid cap of 1: the second local request of uid 3 is queued
            assert_eq!(p.uid_cap, 1);
            assert!(matches!(p.admit(Local, 3, &req(1)), Admit::Run { .. }));
            assert_eq!(p.admit(Local, 3, &req(2)), Admit::Queued);
            // the first one needs the network: deferred, and the worker
            // answers the queued local request first
            assert_eq!(p.defer(3, &req(1)), Admit::Queued);
            assert_eq!(p.next_job(), job(Local, 3, 2));
            p.finish(Local, 3);
            assert_eq!(p.next_job(), job(Remote, 3, 1));
            p.finish(Remote, 3);
            assert_eq!(p.next_job(), None);
            assert_eq!(
                (p.idle, p.queued, p.local.total, p.remote.total),
                (2, 0, 0, 0)
            );
        }
    }
}

thread_local! {
    /// Set in worker threads (see the notify hook).
    static IN_WORKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// This worker's last READ reply, reused for the next one.
    static READ_BUF: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

fn p_ino(p: &crate::package::Package, local: u32) -> u64 {
    p.start_ino() + u64::from(local)
}

fn cstr(b: &[u8]) -> &[u8] {
    &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())]
}
