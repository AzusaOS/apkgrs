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
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use abi::{FileAttr, InHeader, Out, u32_at, u64_at};

use crate::db::{self, Db, Node};
use crate::error::Error;
use crate::package::FileKind;
use crate::sync::RwLockExt as _;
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
/// Background requests (readahead, async reads) the kernel may queue.
const MAX_BACKGROUND: u16 = 64;
const CONGESTION_THRESHOLD: u16 = 48;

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
        let flags =
            MountFlags::READ_ONLY | MountFlags::NO_SUID | MountFlags::NO_DEV | MountFlags::NO_ATIME;
        oscall::fs::linux::mount(
            &opts.fsname,
            path_str(mountpoint)?,
            "fuse.apkg",
            flags,
            &data,
        )?;
        Ok(Mount {
            dev: Arc::new(dev),
            mountpoint: mountpoint.to_path_buf(),
            unmounted: AtomicBool::new(false),
        })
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
    /// Held (shared) by a worker from before it reads a request until the
    /// request is answered; taken exclusively before handing the
    /// connection over, so no request can be lost in between.
    gate: RwLock<()>,
    /// Set while handing over: workers stop reading requests.
    stopping: AtomicBool,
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
            gate: RwLock::new(()),
            stopping: AtomicBool::new(false),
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
        // Workers hold the gate across read *and* reply, so once we own it
        // no request is sitting unanswered in this process.
        self.stopping.store(true, Ordering::SeqCst);
        let _ = (&self.wake).write(&1u64.to_ne_bytes());
        let _gate = self.gate.write_or_recover();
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
    /// unmounted.
    pub fn run(self: &Arc<Self>, threads: usize) {
        let mut handles = Vec::new();
        for i in 1..threads.max(1) {
            let s = self.clone();
            if let Ok(h) = std::thread::Builder::new()
                .name(format!("fuse-{i}"))
                .spawn(move || s.worker())
            {
                handles.push(h);
            }
        }
        self.worker();
        IN_WORKER.set(false);
        for h in handles {
            let _ = h.join();
        }
    }

    fn worker(&self) {
        IN_WORKER.set(true);
        let mut buf = vec![0u8; BUF_SIZE];
        let (dev, wake) = (handle(&*self.mount.dev), handle(&self.wake));
        loop {
            let mut fds = [
                poll_entry(&dev, Interest::READABLE),
                poll_entry(&wake, Interest::READABLE),
            ];
            if let Err(e) = oscall::event::poll(&mut fds, None).map_err(io::Error::from) {
                if e.raw_os_error() == Some(EINTR) {
                    continue;
                }
                crate::log!("apkgfs: poll on /dev/fuse failed: {e}");
                return;
            }
            // A handover is starting: wait on the gate until it is over
            // (exec, or resumed after a failed exec).
            if self.stopping.load(Ordering::SeqCst) {
                drop(self.gate.read_or_recover());
                if self.stopping.load(Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                continue;
            }
            // The gate is held from the read until the reply is sent.
            let _gate = self.gate.read_or_recover();
            if self.stopping.load(Ordering::SeqCst) {
                continue;
            }
            let n = match (&*self.mount.dev).read(&mut buf) {
                Ok(n) => n,
                Err(e) => match e.raw_os_error() {
                    // EAGAIN: another worker took the request
                    Some(ENOENT) | Some(EINTR) | Some(EAGAIN) => continue,
                    Some(ENODEV) => return,
                    _ => {
                        crate::log!("apkgfs: read from /dev/fuse failed: {e}");
                        return;
                    }
                },
            };
            self.last_request
                .store(self.started.elapsed().as_millis() as u64, Ordering::Relaxed);
            let req = &buf[..n];
            let Some(h) = InHeader::parse(req) else {
                continue;
            };
            let body = &req[abi::IN_HEADER_LEN.min(req.len())..];
            // A panic while answering (a bug, a package that trips the
            // squashfs reader) must still answer: the caller would otherwise
            // wait forever, unkillable. The worker goes on serving.
            let reply =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.dispatch(&h, body)))
                    .unwrap_or_else(|_| {
                        crate::log!(
                            "apkgfs: request {} on inode {} panicked, answered EIO",
                            h.opcode,
                            h.nodeid
                        );
                        Self::err(&h, EIO)
                    });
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
            if h.opcode == abi::DESTROY {
                return;
            }
        }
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
