//! A package file backed by a local sparse cache and fetched over HTTP on
//! demand, one verified block at a time.
//!
//! Every block of the squashfs image is checked against the package's hash
//! table (whose own hash is in the signed header) before it is served, so
//! the transport does not need to be trusted and a damaged or partial local
//! cache heals itself.
//!
//! Concurrency: reading blocks already verified takes no lock (an atomic
//! bitset). Hashing local blocks and downloading are done without holding
//! the state lock: the blocks being worked on are claimed as in flight, so
//! a second reader of the same block waits for the first one's result
//! instead of downloading it again, while readers of other blocks proceed.
//!
//! A thread may run in local-only mode (see [`local_only`]): whatever
//! would wait for the network (a download, or a block another thread is
//! downloading) fails at once instead, and the caller retries the request
//! where waiting is fine. The FUSE server uses it to keep requests that
//! can be answered from the cache from waiting behind downloads.

use std::cell::Cell;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::http::Net;
use crate::pkgfile::{HEADER_LEN, Header};
use crate::sig;
use crate::sync::LockExt as _;

/// Most HTTP requests for package data in flight at once, across every
/// package of the process: however many readers miss, network use and the
/// memory holding responses (at most this many runs of [`MAX_RUN_BYTES`])
/// stay bounded. Readers beyond it wait for a slot.
const MAX_DOWNLOADS: usize = 16;

/// Bytes of package data downloaded by this process (verified or not).
static DOWNLOADED: AtomicU64 = AtomicU64::new(0);

/// Total bytes of package data this process downloaded so far: the cache
/// grows by at most this much, which tells when to check its size again.
pub(crate) fn downloaded_total() -> u64 {
    DOWNLOADED.load(Ordering::Relaxed)
}

/// A counting semaphore bounding requests in flight.
pub(crate) struct Limiter {
    used: Mutex<usize>,
    cond: Condvar,
    max: usize,
}

/// A slot of a [`Limiter`], given back when dropped.
struct Slot<'a>(&'a Limiter);

impl Limiter {
    pub(crate) const fn new(max: usize) -> Limiter {
        Limiter {
            used: Mutex::new(0),
            cond: Condvar::new(),
            max,
        }
    }

    /// Wait for a free slot and take it.
    fn acquire(&self) -> Slot<'_> {
        let mut used = self.used.lock_or_recover();
        while *used >= self.max.max(1) {
            used = self.cond.wait(used).unwrap_or_else(|e| e.into_inner());
        }
        *used += 1;
        Slot(self)
    }

    #[cfg(test)]
    fn in_use(&self) -> usize {
        *self.used.lock_or_recover()
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        *self.0.used.lock_or_recover() -= 1;
        self.0.cond.notify_one();
    }
}

thread_local! {
    /// This thread runs in local-only mode (see [`local_only`]).
    static LOCAL_ONLY: Cell<bool> = const { Cell::new(false) };
    /// ... and something it ran needed the network.
    static NEEDED_NET: Cell<bool> = const { Cell::new(false) };
}

/// Run `f` in local-only mode: anything that would wait for the network
/// (a block or hash table not in the local cache, a block another thread
/// is downloading) fails at once instead. Returns `None` when that
/// happened (whatever `f` returned is then meaningless: run it again
/// normally), else what `f` returned. Nothing is cached as failed because
/// of it.
#[cfg_attr(not(feature = "fuse"), allow(dead_code))]
pub(crate) fn local_only<R>(f: impl FnOnce() -> R) -> Option<R> {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            LOCAL_ONLY.set(false);
        }
    }
    LOCAL_ONLY.set(true);
    NEEDED_NET.set(false);
    let r = {
        let _reset = Reset;
        f()
    };
    (!NEEDED_NET.replace(false)).then_some(r)
}

/// Whether the current thread runs in local-only mode (see [`local_only`]).
pub(crate) fn is_local_only() -> bool {
    LOCAL_ONLY.get()
}

/// Whether, in local-only mode, something needed the network: an error
/// returned meanwhile is not a real failure (not to be remembered).
pub(crate) fn needed_network() -> bool {
    LOCAL_ONLY.get() && NEEDED_NET.get()
}

/// Called before waiting for the network: in local-only mode, records that
/// and returns the error to give up with.
pub(crate) fn network_wait() -> Result<()> {
    if LOCAL_ONLY.get() {
        Err(refuse_wait())
    } else {
        Ok(())
    }
}

/// In local-only mode: record that something had to wait (it may be for
/// the network), and return the error to give up with.
pub(crate) fn refuse_wait() -> Error {
    NEEDED_NET.set(true);
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::WouldBlock,
        "needs the network (local-only mode)",
    ))
}

/// The process-wide download limiter.
static DOWNLOADS: Limiter = Limiter::new(MAX_DOWNLOADS);

/// Fetch `len` bytes of `url` at `off`; the caller holds a [`Slot`].
fn get_range(net: &Net, _slot: &Slot<'_>, url: &str, off: u64, len: u64) -> Result<Vec<u8>> {
    let data = net.get_range(url, off, len)?;
    DOWNLOADED.fetch_add(data.len() as u64, Ordering::Relaxed);
    Ok(data)
}

/// Largest single range request, in bytes.
const MAX_RUN_BYTES: u64 = 16 << 20;
/// Read-ahead after a random miss, in bytes.
const MIN_READAHEAD: u64 = 512 << 10;
/// Read-ahead ceiling; it doubles on each sequential miss up to this.
const MAX_READAHEAD: u64 = 8 << 20;
/// A block the repository served corrupt is not downloaded again for this
/// long: reads needing it fail at once, background filling skips it.
const BAD_BLOCK_RETRY: Duration = Duration::from_secs(600);

/// One bit per block, readable without a lock. Bits are only ever set:
/// a block once verified stays so for the life of the [`RemoteFile`].
struct Bits(Box<[AtomicU64]>);

impl Bits {
    fn new(n: usize) -> Bits {
        Bits((0..n.div_ceil(64)).map(|_| AtomicU64::new(0)).collect())
    }

    fn get(&self, i: usize) -> bool {
        self.0[i / 64].load(Ordering::Acquire) & (1 << (i % 64)) != 0
    }

    /// Set bit `i`; the block's bytes must be in the file before.
    fn set(&self, i: usize) {
        self.0[i / 64].fetch_or(1 << (i % 64), Ordering::Release);
    }

    /// Whether bits `first..=last` are all set.
    fn all(&self, first: usize, last: usize) -> bool {
        let (fw, lw) = (first / 64, last / 64);
        (fw..=lw).all(|w| {
            let lo = if w == fw { first % 64 } else { 0 };
            let hi = if w == lw { last % 64 } else { 63 };
            let mask = (u64::MAX >> (63 - hi)) & (u64::MAX << lo);
            self.0[w].load(Ordering::Acquire) & mask == mask
        })
    }
}

/// [`Blocks::busy`] of a block nobody works on.
const FREE: u8 = 0;
/// [`Blocks::busy`] of a block claimed by a thread checking the local copy.
const CHECKING: u8 = 1;
/// [`Blocks::busy`] of a block claimed by a thread downloading it.
const DOWNLOADING: u8 = 2;

/// Mutable state of a [`RemoteFile`], under its lock.
struct Blocks {
    /// Per block: [`FREE`], or claimed by a thread that is [`CHECKING`] or
    /// [`DOWNLOADING`] it (see [`Claim`]).
    busy: Vec<u8>,
    /// Threads waiting for claimed blocks (on [`RemoteFile::cond`]).
    waiters: usize,
    /// Block right after the last fetched run (sequential detection).
    next_seq: usize,
    /// Current read-ahead window, bytes.
    readahead: u64,
    /// Background filling: every block before this one is verified.
    fill_pos: usize,
    /// Blocks that failed verification when downloaded, with when they may
    /// be tried again.
    bad: HashMap<usize, Instant>,
}

impl Blocks {
    /// Whether block `i` was served corrupt recently (see [`BAD_BLOCK_RETRY`]).
    fn is_bad(&mut self, i: usize) -> bool {
        match self.bad.get(&i) {
            Some(until) if Instant::now() < *until => true,
            Some(_) => {
                self.bad.remove(&i);
                false
            }
            None => false,
        }
    }
}

/// Blocks `lo..hi`, claimed in flight by the current thread: others wanting
/// them wait. Dropping it (error, panic) releases what is left and wakes
/// the waiters, who then check the blocks again.
///
/// Must not be dropped while the state lock is held: release it with
/// [`Claim::release`] instead.
struct Claim<'a> {
    rf: &'a RemoteFile,
    lo: usize,
    hi: usize,
}

impl<'a> Claim<'a> {
    /// Claim block `i`, which must be free.
    fn new(rf: &'a RemoteFile, st: &mut Blocks, i: usize) -> Claim<'a> {
        debug_assert_eq!(st.busy[i], FREE);
        st.busy[i] = CHECKING;
        Claim {
            rf,
            lo: i,
            hi: i + 1,
        }
    }

    /// Extend the claim over the blocks after it, up to `limit`, while they
    /// are missing, free and not known bad.
    fn extend(&mut self, st: &mut Blocks, limit: usize) {
        while self.hi <= limit {
            let j = self.hi;
            if self.rf.verified.get(j) || st.busy[j] != FREE || st.is_bad(j) {
                break;
            }
            st.busy[j] = CHECKING;
            self.hi += 1;
        }
    }

    /// Release the claimed blocks from `hi` on.
    fn truncate(&mut self, st: &mut Blocks, hi: usize) {
        if hi < self.hi {
            st.busy[hi..self.hi].fill(FREE);
            self.hi = hi;
            if st.waiters > 0 {
                self.rf.cond.notify_all();
            }
        }
    }

    /// Release the claimed blocks before `lo`.
    fn advance(&mut self, st: &mut Blocks, lo: usize) {
        if lo > self.lo {
            st.busy[self.lo..lo].fill(FREE);
            self.lo = lo;
            if st.waiters > 0 {
                self.rf.cond.notify_all();
            }
        }
    }

    fn release(&mut self, st: &mut Blocks) {
        self.truncate(st, self.lo);
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.hi > self.lo {
            let mut st = self.rf.blocks.lock_or_recover();
            self.release(&mut st);
        }
    }
}

/// Outcome of one [`RemoteFile::fill`] step.
pub(crate) struct Fill {
    /// Bytes downloaded by this step.
    pub(crate) downloaded: u64,
    /// Every block is now present and verified.
    pub(crate) complete: bool,
    /// Nothing more can be done for now: what is missing was served
    /// corrupt recently.
    pub(crate) stalled: bool,
}

#[cfg(any(unix, target_os = "fullrust"))]
pub(crate) mod pio {
    use std::fs::File;
    use std::io::Result;
    use std::os::unix::fs::FileExt;

    pub(crate) struct PFile(File);
    impl PFile {
        pub(crate) fn new(f: File) -> Self {
            PFile(f)
        }
        pub(crate) fn read_at(&self, buf: &mut [u8], off: u64) -> Result<usize> {
            let mut done = 0;
            while done < buf.len() {
                match self.0.read_at(&mut buf[done..], off + done as u64)? {
                    0 => break,
                    n => done += n,
                }
            }
            Ok(done)
        }
        pub(crate) fn write_at(&self, buf: &[u8], off: u64) -> Result<()> {
            self.0.write_all_at(buf, off)
        }
    }
}

#[cfg(not(any(unix, target_os = "fullrust")))]
pub(crate) mod pio {
    use std::fs::File;
    use std::io::{Read, Result, Seek, SeekFrom, Write};
    use std::sync::Mutex;

    pub(crate) struct PFile(Mutex<File>);
    impl PFile {
        pub(crate) fn new(f: File) -> Self {
            PFile(Mutex::new(f))
        }
        pub(crate) fn read_at(&self, buf: &mut [u8], off: u64) -> Result<usize> {
            let mut f = self.0.lock_or_recover();
            f.seek(SeekFrom::Start(off))?;
            let mut done = 0;
            while done < buf.len() {
                match f.read(&mut buf[done..])? {
                    0 => break,
                    n => done += n,
                }
            }
            Ok(done)
        }
        pub(crate) fn write_at(&self, buf: &[u8], off: u64) -> Result<()> {
            let mut f = self.0.lock_or_recover();
            f.seek(SeekFrom::Start(off))?;
            f.write_all(buf)
        }
    }
}

/// Lazily fetched, verified package file.
pub struct RemoteFile {
    url: String,
    net: Arc<Net>,
    file: pio::PFile,
    header: Header,
    /// Length of the squashfs image.
    data_len: u64,
    hashes: Vec<[u8; 32]>,
    /// One bit per block: verified present in the local file.
    verified: Bits,
    blocks: Mutex<Blocks>,
    /// Signalled whenever claimed blocks are released.
    cond: Condvar,
    /// Hash of a full block of zeros (what a missing block reads as).
    zero_hash: OnceLock<[u8; 32]>,
    /// Bounds the downloads in flight ([`DOWNLOADS`] but in tests).
    limiter: &'static Limiter,
}

impl std::fmt::Debug for RemoteFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteFile")
            .field("url", &self.url)
            .field("data_len", &self.data_len)
            .finish()
    }
}

/// Write `data` at `off` unless the file already holds exactly it, so
/// reopening a cached package writes nothing.
fn write_if_changed(file: &pio::PFile, data: &[u8], off: u64, fresh: bool) -> Result<()> {
    if !fresh {
        let mut cur = vec![0u8; data.len()];
        if file.read_at(&mut cur, off)? == data.len() && cur == data {
            return Ok(());
        }
    }
    Ok(file.write_at(data, off)?)
}

impl RemoteFile {
    /// Open (creating if needed) the local cache at `local` for the package
    /// at `url`. `raw_header`, `signature` and `meta` come from the signed
    /// database; `hash` is the package id and `size` the `.apkg` file size.
    #[allow(clippy::too_many_arguments)]
    pub fn open(
        net: Arc<Net>,
        url: &str,
        local: &Path,
        raw_header: &[u8],
        signature: &[u8],
        meta: Option<&[u8]>,
        hash: &[u8; 32],
        size: u64,
    ) -> Result<RemoteFile> {
        let header = Header::verify(raw_header, signature, hash)?;
        let data_off = u64::from(header.data_offset);
        if data_off > size || (header.table_offset as u64 + header.table_len as u64) > data_off {
            return Err(Error::Format("package layout out of bounds".into()));
        }
        let data_len = size - data_off;
        let blocks = data_len.div_ceil(u64::from(header.block_size)) as usize;
        if header.table_len as usize != blocks * 32 {
            return Err(Error::Format(format!(
                "hash table has {} entries, image needs {blocks}",
                header.table_len / 32
            )));
        }

        if let Some(dir) = local.parent() {
            fs::create_dir_all(dir)?;
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(local)?;
        let old_len = f.metadata()?.len();
        if old_len != size {
            f.set_len(size)?;
        }
        // the modification time tells cache cleanup when the package was
        // last opened, by any process (best effort)
        let _ = f.set_modified(std::time::SystemTime::now());
        // a new (or emptied) file holds nothing worth comparing
        let fresh = old_len == 0;
        let file = pio::PFile::new(f);

        // Keep the local copy a complete, valid .apkg: header, metadata,
        // signature and hash table are written up front (when not there
        // already).
        write_if_changed(&file, raw_header, 0, fresh)?;
        if let Some(meta) = meta
            && meta.len() == header.meta_len as usize
            && sig::sha256(meta) == header.meta_hash
        {
            write_if_changed(&file, meta, u64::from(header.meta_offset), fresh)?;
        }
        if (header.sig_offset as usize) >= HEADER_LEN
            && u64::from(header.sig_offset) + signature.len() as u64 <= data_off
        {
            write_if_changed(&file, signature, u64::from(header.sig_offset), fresh)?;
        }

        let mut table = vec![0u8; header.table_len as usize];
        let n = if fresh {
            0
        } else {
            file.read_at(&mut table, u64::from(header.table_offset))?
        };
        if n != table.len() || sig::sha256(&table) != header.table_hash {
            network_wait()?;
            let slot = DOWNLOADS.acquire();
            table = get_range(
                &net,
                &slot,
                url,
                u64::from(header.table_offset),
                u64::from(header.table_len),
            )?;
            if sig::sha256(&table) != header.table_hash {
                return Err(Error::Integrity("corrupted hash table".into()));
            }
            file.write_at(&table, u64::from(header.table_offset))?;
        }
        let hashes = table.as_chunks::<32>().0.to_vec();
        Ok(RemoteFile::with_parts(
            net, url, file, header, data_len, hashes,
        ))
    }

    /// A remote file over `file`, whose header and hash table are trusted.
    fn with_parts(
        net: Arc<Net>,
        url: &str,
        file: pio::PFile,
        header: Header,
        data_len: u64,
        hashes: Vec<[u8; 32]>,
    ) -> RemoteFile {
        let blocks = hashes.len();
        RemoteFile {
            url: url.to_string(),
            net,
            file,
            header,
            data_len,
            hashes,
            verified: Bits::new(blocks),
            blocks: Mutex::new(Blocks {
                busy: vec![FREE; blocks],
                waiters: 0,
                next_seq: usize::MAX,
                readahead: MIN_READAHEAD,
                fill_pos: 0,
                bad: HashMap::new(),
            }),
            cond: Condvar::new(),
            zero_hash: OnceLock::new(),
            limiter: &DOWNLOADS,
        }
    }

    /// Estimated memory held: the hash table and the per-block state
    /// (verified bits, in-flight flags), besides fixed-size fields.
    pub(crate) fn mem_size(&self) -> usize {
        std::mem::size_of::<RemoteFile>()
            + self.url.len()
            + self.hashes.capacity() * 32
            + self.verified.0.len() * 8
            + self.lock().busy.capacity()
    }

    /// Size of the squashfs image.
    pub fn data_len(&self) -> u64 {
        self.data_len
    }

    fn block_range(&self, i: usize) -> (u64, usize) {
        let bs = u64::from(self.header.block_size);
        let start = i as u64 * bs;
        (start, (self.data_len - start).min(bs) as usize)
    }

    fn lock(&self) -> MutexGuard<'_, Blocks> {
        self.blocks.lock_or_recover()
    }

    /// Check block `i` of the local file against the hash table.
    fn local_ok(&self, i: usize, buf: &mut Vec<u8>) -> Result<bool> {
        let (start, len) = self.block_range(i);
        buf.resize(len, 0);
        let n = self
            .file
            .read_at(buf, u64::from(self.header.data_offset) + start)?;
        if n != len {
            return Ok(false);
        }
        // a block never downloaded reads as zeros (sparse file): telling
        // that apart is much cheaper than hashing it
        if len == self.header.block_size as usize
            && buf.chunks(64).all(|c| c.iter().fold(0, |a, &b| a | b) == 0)
        {
            let zero = self.zero_hash.get_or_init(|| sig::sha256(buf));
            return Ok(*zero == self.hashes[i]);
        }
        Ok(sig::sha256(buf) == self.hashes[i])
    }

    fn blocks_in(&self, bytes: u64) -> usize {
        (bytes / u64::from(self.header.block_size)).max(1) as usize
    }

    /// Wait until block `i` is not claimed by another thread; `None` when
    /// it turned out verified. In local-only mode, a block being
    /// downloaded is not waited for (see [`network_wait`]).
    fn wait_free<'a>(&'a self, i: usize) -> Result<Option<MutexGuard<'a, Blocks>>> {
        let mut st = self.lock();
        loop {
            if self.verified.get(i) {
                return Ok(None);
            }
            match st.busy[i] {
                FREE => return Ok(Some(st)),
                DOWNLOADING => network_wait()?,
                _ => {}
            }
            st.waiters += 1;
            st = self.cond.wait(st).unwrap_or_else(|e| e.into_inner());
            st.waiters -= 1;
        }
    }

    /// Make blocks `first..=last` present and verified.
    fn ensure(&self, first: usize, last: usize) -> Result<()> {
        if self.verified.all(first, last) {
            return Ok(());
        }
        let mut buf = Vec::new();
        let mut i = first;
        while i <= last {
            let Some(mut st) = self.wait_free(i)? else {
                i += 1;
                continue;
            };
            // check what is there locally, up to the first missing block
            let mut claim = Claim::new(self, &mut st, i);
            claim.extend(&mut st, last);
            drop(st);
            let mut j = i;
            while j < claim.hi && self.local_ok(j, &mut buf)? {
                self.verified.set(j);
                j += 1;
            }
            let mut st = self.lock();
            if j == claim.hi {
                claim.release(&mut st);
                i = j;
                continue;
            }
            claim.advance(&mut st, j);
            i = j;
            if st.is_bad(i) {
                claim.release(&mut st);
                return Err(self.bad_block(i));
            }
            if let Err(e) = network_wait() {
                claim.release(&mut st);
                return Err(e);
            }
            // block i is missing: fetch a run of missing blocks starting
            // here, extended past `last` by the read-ahead window, which
            // grows while access stays sequential.
            st.readahead = if i == st.next_seq {
                (st.readahead * 2).min(MAX_READAHEAD)
            } else {
                MIN_READAHEAD
            };
            let limit = (last + self.blocks_in(st.readahead))
                .min(self.hashes.len() - 1)
                .min(i + self.blocks_in(MAX_RUN_BYTES) - 1);
            claim.extend(&mut st, limit);
            drop(st);
            let end = self.fetch_run(claim, &mut buf, true)?;
            // only the blocks asked for must be good; a corrupt block in the
            // read-ahead is left for whoever needs it
            if let Some(k) = (i..=end.min(last)).find(|&k| !self.verified.get(k)) {
                return Err(self.bad_block(k));
            }
            i = end + 1;
        }
        Ok(())
    }

    fn bad_block(&self, i: usize) -> Error {
        Error::Integrity(format!("block {i} of {} failed verification", self.url))
    }

    /// Download the run of blocks `claim` starts with: its first block is
    /// missing locally, the run stops before the first of the others found
    /// present (which is marked verified). Blocks that verify are written
    /// and marked verified, the others are marked bad (see
    /// [`BAD_BLOCK_RETRY`]). `seq`: a reader, for sequential detection.
    /// Returns the last block of the run.
    fn fetch_run(&self, mut claim: Claim<'_>, buf: &mut Vec<u8>, seq: bool) -> Result<usize> {
        let (first, hi) = (claim.lo, claim.hi);
        let mut last = first;
        while last + 1 < hi {
            let next = last + 1;
            if self.local_ok(next, buf)? {
                self.verified.set(next);
                break;
            }
            last = next;
        }
        {
            // what is left is downloaded: local-only readers don't wait
            // for it (see `wait_free`)
            let mut st = self.lock();
            claim.truncate(&mut st, last + 1);
            st.busy[first..=last].fill(DOWNLOADING);
            if st.waiters > 0 {
                self.cond.notify_all();
            }
        }
        let bad = self.fetch(first, last);
        let mut st = self.lock();
        let bad = bad.inspect_err(|_| claim.release(&mut st))?;
        let until = Instant::now() + BAD_BLOCK_RETRY;
        for i in bad {
            st.bad.insert(i, until);
        }
        if seq {
            st.next_seq = last + 1;
        }
        claim.release(&mut st);
        Ok(last)
    }

    /// Download blocks `first..=last`, which the caller has claimed; the
    /// ones that verify are written and marked verified, the others are
    /// returned.
    fn fetch(&self, first: usize, last: usize) -> Result<Vec<usize>> {
        let (start, _) = self.block_range(first);
        let (lstart, llen) = self.block_range(last);
        let len = lstart + llen as u64 - start;
        let base = u64::from(self.header.data_offset);
        // the slot is held until the data is written: what waits in
        // memory is bounded too
        let slot = self.limiter.acquire();
        let data = get_range(&self.net, &slot, &self.url, base + start, len)?;
        let bs = self.header.block_size as usize;
        let mut bad = Vec::new();
        for (k, chunk) in data.chunks(bs).enumerate() {
            let i = first + k;
            if sig::sha256(chunk) == self.hashes[i] {
                self.file.write_at(chunk, base + start + (k * bs) as u64)?;
                self.verified.set(i);
            } else {
                crate::log!(
                    "apkgdb: block {i} of {} failed verification, not retrying it for {} s",
                    self.url,
                    BAD_BLOCK_RETRY.as_secs()
                );
                bad.push(i);
            }
        }
        Ok(bad)
    }

    /// Read squashfs image bytes at `offset`; returns bytes read (short only
    /// at end of image).
    pub fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if offset >= self.data_len || buf.is_empty() {
            return Ok(0);
        }
        let len = (buf.len() as u64).min(self.data_len - offset) as usize;
        let bs = u64::from(self.header.block_size);
        let first = (offset / bs) as usize;
        let last = ((offset + len as u64 - 1) / bs) as usize;
        self.ensure(first, last)?;
        let n = self
            .file
            .read_at(&mut buf[..len], u64::from(self.header.data_offset) + offset)?;
        if n != len {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short read from cache",
            )));
        }
        Ok(len)
    }

    /// One step of background filling: verify the blocks already on disk
    /// from where the last step stopped (at most `max_verify` bytes), and
    /// download the next run of missing blocks (at most `max_download`
    /// bytes). Read-ahead state is left alone: this is not a reader, and
    /// blocks readers are working on are left to them.
    pub(crate) fn fill(&self, max_download: u64, max_verify: u64) -> Result<Fill> {
        let n = self.hashes.len();
        let bs = u64::from(self.header.block_size);
        let mut buf = Vec::new();
        let mut checked = 0u64;
        // blocks skipped because a reader has them
        let mut skipped = false;
        let mut st = self.lock();
        while st.fill_pos < n && self.verified.get(st.fill_pos) {
            st.fill_pos += 1;
        }
        let mut i = st.fill_pos;
        while i < n {
            if self.verified.get(i) || st.is_bad(i) {
                i += 1;
                continue;
            }
            if st.busy[i] != FREE {
                skipped = true;
                i += 1;
                continue;
            }
            if checked >= max_verify {
                return Ok(Fill {
                    downloaded: 0,
                    complete: false,
                    stalled: false,
                });
            }
            checked += bs;
            let mut claim = Claim::new(self, &mut st, i);
            drop(st);
            if self.local_ok(i, &mut buf)? {
                self.verified.set(i);
                st = self.lock();
                claim.release(&mut st);
                i += 1;
                continue;
            }
            // block i is missing: download the run of missing blocks after it
            st = self.lock();
            claim.extend(&mut st, (i + self.blocks_in(max_download) - 1).min(n - 1));
            drop(st);
            let end = self.fetch_run(claim, &mut buf, false)?;
            let (start, _) = self.block_range(i);
            let (lstart, llen) = self.block_range(end);
            return Ok(Fill {
                downloaded: lstart + llen as u64 - start,
                complete: self.verified.all(0, n - 1),
                stalled: false,
            });
        }
        let complete = st.fill_pos >= n || self.verified.all(st.fill_pos, n - 1);
        Ok(Fill {
            downloaded: 0,
            complete,
            // whatever is missing was served corrupt recently (unless a
            // reader is busy with it)
            stalled: !complete && !skipped,
        })
    }

    /// Fetch and verify the whole image (e.g. to pre-cache a package).
    pub fn fetch_all(&self) -> Result<()> {
        let n = self.hashes.len();
        let mut i = 0;
        while i < n {
            let last = (i + self.blocks_in(MAX_RUN_BYTES) - 1).min(n - 1);
            self.ensure(i, last)?;
            i = last + 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::{Fetcher, Response};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    const BS: usize = 4096;

    /// Serves `data` from memory; can be held, made to fail or panic, and
    /// corrupt one block.
    #[derive(Default)]
    struct Mem {
        data: Vec<u8>,
        requests: AtomicUsize,
        /// While set, requests wait (see `open_gate`).
        held: Mutex<bool>,
        gate: Condvar,
        /// Requests currently waiting on the gate.
        waiting: AtomicUsize,
        /// Next request: 1 errors, 2 panics.
        fail_next: AtomicUsize,
        corrupt_block: Option<usize>,
    }

    impl Mem {
        fn hold(&self) {
            *self.held.lock().unwrap() = true;
        }
        fn open_gate(&self) {
            *self.held.lock().unwrap() = false;
            self.gate.notify_all();
        }
        fn wait_for_waiting(&self, n: usize) {
            let t = Instant::now();
            while self.waiting.load(Ordering::SeqCst) < n {
                assert!(t.elapsed() < Duration::from_secs(10), "no request came");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        fn requests(&self) -> usize {
            self.requests.load(Ordering::SeqCst)
        }
    }

    impl Fetcher for Mem {
        fn get(&self, url: &str, range: Option<(u64, u64)>) -> Result<Response> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            {
                let mut held = self.held.lock().unwrap();
                self.waiting.fetch_add(1, Ordering::SeqCst);
                while *held {
                    held = self.gate.wait(held).unwrap();
                }
                self.waiting.fetch_sub(1, Ordering::SeqCst);
            }
            match self.fail_next.swap(0, Ordering::SeqCst) {
                // not Unreachable: that would make the next requests
                // fail at once (see the http tests)
                1 => return Err(Error::Http(format!("{url}: test failure"))),
                2 => panic!("fetcher panics"),
                _ => {}
            }
            let (o, l) = range.unwrap();
            let (o, l) = (o as usize, l as usize);
            let mut body = self.data[o..o + l].to_vec();
            if let Some(b) = self.corrupt_block
                && (o..o + l).contains(&(b * BS))
            {
                body[b * BS - o] ^= 0xff;
            }
            Ok(Response::new(206, body))
        }
    }

    fn data(len: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    struct Fixture {
        rf: Arc<RemoteFile>,
        mem: Arc<Mem>,
        path: PathBuf,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    /// A remote file of `blocks` blocks of [`BS`] bytes (the last one
    /// short), with its local cache at `name` (reused if `keep`).
    fn fixture(name: &str, blocks: usize, mem: Mem, keep: bool) -> Fixture {
        let mut mem = mem;
        mem.data = data(blocks * BS - 100);
        let mem = Arc::new(mem);
        let path =
            std::env::temp_dir().join(format!("apkg-remote-test-{}-{name}", std::process::id()));
        if !keep {
            let _ = fs::remove_file(&path);
        }
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .unwrap();
        f.set_len(mem.data.len() as u64).unwrap();
        let hashes: Vec<[u8; 32]> = mem.data.chunks(BS).map(sig::sha256).collect();
        let header = Header {
            flags: 0,
            created: 0,
            created_nsec: 0,
            meta_offset: 0,
            meta_len: 0,
            meta_hash: [0; 32],
            table_offset: 0,
            table_len: hashes.len() as u32 * 32,
            table_hash: [0; 32],
            sig_offset: 0,
            data_offset: 0,
            block_size: BS as u32,
        };
        let net = Arc::new(Net::new(Some(mem.clone()), false));
        let mut rf = RemoteFile::with_parts(
            net,
            "mem://pkg",
            pio::PFile::new(f),
            header,
            mem.data.len() as u64,
            hashes,
        );
        // its own: tests run in parallel, and hold requests
        rf.limiter = Box::leak(Box::new(Limiter::new(MAX_DOWNLOADS)));
        Fixture {
            rf: Arc::new(rf),
            mem,
            path,
        }
    }

    fn read(rf: &RemoteFile, block: usize) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 100];
        rf.read_at((block * BS) as u64, &mut buf)?;
        Ok(buf)
    }

    fn expect(f: &Fixture, block: usize) -> Vec<u8> {
        f.mem.data[block * BS..block * BS + 100].to_vec()
    }

    /// Run `f` on a thread; fail if it takes more than a few seconds.
    fn promptly<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let t = std::thread::spawn(f);
        let start = Instant::now();
        while !t.is_finished() {
            assert!(start.elapsed() < Duration::from_secs(5), "blocked");
            std::thread::sleep(Duration::from_millis(1));
        }
        t.join().unwrap()
    }

    #[test]
    fn bits() {
        let b = Bits::new(200);
        assert!(!b.all(0, 0));
        for i in 3..=130 {
            b.set(i);
        }
        assert!(b.all(3, 130) && b.all(64, 127) && b.all(63, 64) && b.all(5, 5));
        assert!(!b.all(2, 130) && !b.all(3, 131) && !b.all(0, 199));
        assert!(b.get(3) && !b.get(2) && !b.get(131));
    }

    #[test]
    fn reads_fetch_verify_and_cache() {
        let f = fixture("basic", 300, Mem::default(), false);
        assert_eq!(read(&f.rf, 5).unwrap(), expect(&f, 5));
        assert_eq!(f.mem.requests(), 1);
        // within the read-ahead: no new request
        assert_eq!(read(&f.rf, 6).unwrap(), expect(&f, 6));
        assert_eq!(f.mem.requests(), 1);
        // the last, short block
        let mut buf = vec![0u8; BS];
        let n = f.rf.read_at((299 * BS) as u64, &mut buf).unwrap();
        assert_eq!(&buf[..n], &f.mem.data[299 * BS..]);
        f.rf.fetch_all().unwrap();
        assert!(f.rf.verified.all(0, 299));
        // a new instance over the same file re-verifies it locally
        let g = fixture("basic", 300, Mem::default(), true);
        g.rf.net.set_offline(true);
        g.rf.fetch_all().unwrap();
        assert_eq!(read(&g.rf, 200).unwrap(), expect(&g, 200));
        assert_eq!(g.mem.requests(), 0);
    }

    #[test]
    fn concurrent_readers_of_a_missing_block_download_it_once() {
        let f = fixture("once", 300, Mem::default(), false);
        f.mem.hold();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let rf = f.rf.clone();
                std::thread::spawn(move || read(&rf, 10))
            })
            .collect();
        f.mem.wait_for_waiting(1);
        std::thread::sleep(Duration::from_millis(50));
        f.mem.open_gate();
        for t in threads {
            assert_eq!(t.join().unwrap().unwrap(), expect(&f, 10));
        }
        assert_eq!(f.mem.requests(), 1);
    }

    #[test]
    fn cached_reads_are_not_blocked_by_a_slow_fetch() {
        let f = fixture("slow", 1000, Mem::default(), false);
        read(&f.rf, 0).unwrap();
        f.mem.hold();
        let slow = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 900)
        });
        f.mem.wait_for_waiting(1);
        // a cached block reads at once
        let rf = f.rf.clone();
        assert_eq!(promptly(move || read(&rf, 0)).unwrap(), expect(&f, 0));
        // a block elsewhere is downloaded alongside
        let other = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 400)
        });
        f.mem.wait_for_waiting(2);
        assert!(!slow.is_finished());
        f.mem.open_gate();
        assert_eq!(slow.join().unwrap().unwrap(), expect(&f, 900));
        assert_eq!(other.join().unwrap().unwrap(), expect(&f, 400));
        assert_eq!(f.mem.requests(), 3);
    }

    #[test]
    fn downloads_in_flight_are_bounded() {
        let mut f = fixture("bounded", 1000, Mem::default(), false);
        let limiter: &'static Limiter = Box::leak(Box::new(Limiter::new(2)));
        Arc::get_mut(&mut f.rf).unwrap().limiter = limiter;
        f.mem.hold();
        let readers: Vec<_> = (0..6)
            .map(|k| {
                let rf = f.rf.clone();
                std::thread::spawn(move || read(&rf, k * 150))
            })
            .collect();
        f.mem.wait_for_waiting(2);
        std::thread::sleep(Duration::from_millis(100));
        // two requests went out, the other readers wait for a slot
        assert_eq!(f.mem.requests(), 2);
        assert_eq!(limiter.in_use(), 2);
        f.mem.open_gate();
        for (k, t) in readers.into_iter().enumerate() {
            assert_eq!(t.join().unwrap().unwrap(), expect(&f, k * 150));
        }
        assert_eq!(f.mem.requests(), 6);
        assert_eq!(limiter.in_use(), 0);
    }

    #[test]
    fn background_fill_does_not_block_readers() {
        let f = fixture("fillslow", 300, Mem::default(), false);
        read(&f.rf, 299).unwrap();
        f.mem.hold();
        let filler = std::thread::spawn({
            let rf = f.rf.clone();
            move || rf.fill(64 << 10, 1 << 20).map(|s| s.downloaded)
        });
        f.mem.wait_for_waiting(1);
        let rf = f.rf.clone();
        assert_eq!(promptly(move || read(&rf, 299)).unwrap(), expect(&f, 299));
        f.mem.open_gate();
        assert_eq!(filler.join().unwrap().unwrap(), 64 << 10);
    }

    fn failed_fetch_releases_waiters(mode: usize) {
        let f = fixture(&format!("fail{mode}"), 300, Mem::default(), false);
        f.mem.fail_next.store(mode, Ordering::SeqCst);
        f.mem.hold();
        let first = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 10)
        });
        f.mem.wait_for_waiting(1);
        let second_started = Arc::new(AtomicBool::new(false));
        let second = std::thread::spawn({
            let (rf, started) = (f.rf.clone(), second_started.clone());
            move || {
                started.store(true, Ordering::SeqCst);
                read(&rf, 10)
            }
        });
        while !second_started.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(50));
        // the second reader waits for the first instead of downloading
        assert_eq!(f.mem.requests(), 1);
        f.mem.open_gate();
        match mode {
            1 => assert!(first.join().unwrap().is_err()),
            _ => assert!(first.join().is_err(), "the fetcher panics"),
        }
        // then downloads it itself
        assert_eq!(second.join().unwrap().unwrap(), expect(&f, 10));
        assert_eq!(f.mem.requests(), 2);
        assert!(f.rf.lock().busy.iter().all(|&b| b == FREE));
    }

    #[test]
    fn failed_fetch_releases_waiters_error() {
        failed_fetch_releases_waiters(1);
    }

    #[test]
    fn failed_fetch_releases_waiters_panic() {
        failed_fetch_releases_waiters(2);
    }

    #[test]
    fn corrupt_block_fails_at_once_and_is_not_downloaded_again() {
        let mem = Mem {
            corrupt_block: Some(12),
            ..Mem::default()
        };
        let f = fixture("corrupt", 300, mem, false);
        // in the read-ahead of a good read: left for whoever needs it
        assert_eq!(read(&f.rf, 10).unwrap(), expect(&f, 10));
        assert_eq!(f.mem.requests(), 1);
        for _ in 0..3 {
            let e = read(&f.rf, 12).unwrap_err();
            assert!(e.to_string().contains("failed verification"), "{e}");
        }
        assert_eq!(f.mem.requests(), 1);
        // around it, all is fine
        assert_eq!(read(&f.rf, 13).unwrap(), expect(&f, 13));
        // background filling skips it, then stalls on it
        let mut steps = 0;
        loop {
            let s = f.rf.fill(64 << 10, 1 << 20).unwrap();
            if s.stalled {
                assert!(!s.complete);
                break;
            }
            steps += 1;
            assert!(steps < 1000);
        }
        let before = f.mem.requests();
        assert!(read(&f.rf, 12).is_err());
        assert!(f.rf.fill(64 << 10, 1 << 20).unwrap().stalled);
        assert_eq!(f.mem.requests(), before);
        // once the delay is over, it is tried again
        f.rf.lock().bad.insert(12, Instant::now());
        assert!(read(&f.rf, 12).is_err());
        assert_eq!(f.mem.requests(), before + 1);
    }

    #[test]
    fn fill_completes_and_skips_blocks_readers_have() {
        let f = fixture("fill", 300, Mem::default(), false);
        f.mem.hold();
        let reader = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 0)
        });
        f.mem.wait_for_waiting(1);
        // the blocks the reader is downloading are skipped
        let filler = std::thread::spawn({
            let rf = f.rf.clone();
            move || rf.fill(64 << 10, 1 << 20).map(|s| s.downloaded)
        });
        f.mem.wait_for_waiting(2);
        f.mem.open_gate();
        assert_eq!(reader.join().unwrap().unwrap(), expect(&f, 0));
        assert_eq!(filler.join().unwrap().unwrap(), 64 << 10);
        let mut steps = 0;
        while !f.rf.fill(64 << 10, 1 << 20).unwrap().complete {
            steps += 1;
            assert!(steps < 1000);
        }
        assert!(f.rf.verified.all(0, 299));
        f.rf.net.set_offline(true);
        assert_eq!(read(&f.rf, 250).unwrap(), expect(&f, 250));
    }

    #[test]
    fn local_only_reads_never_wait_for_the_network() {
        let f = fixture("localonly", 300, Mem::default(), false);
        read(&f.rf, 5).unwrap();
        assert_eq!(f.mem.requests(), 1);
        // verified blocks: answered
        let rf = f.rf.clone();
        let got = promptly(move || local_only(|| read(&rf, 5).unwrap()));
        assert_eq!(got, Some(expect(&f, 5)));
        // a missing block: given up at once, nothing downloaded, and the
        // claim is released
        let rf = f.rf.clone();
        assert!(promptly(move || local_only(|| read(&rf, 200).is_err())).is_none());
        assert_eq!(f.mem.requests(), 1);
        assert!(f.rf.lock().busy.iter().all(|&b| b == FREE));
        assert!(!needed_network() && !is_local_only());
        // a block another thread is downloading is not waited for
        f.mem.hold();
        let slow = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 250)
        });
        f.mem.wait_for_waiting(1);
        let rf = f.rf.clone();
        assert!(promptly(move || local_only(|| read(&rf, 250).is_err())).is_none());
        // in normal mode, it is
        let waiter = std::thread::spawn({
            let rf = f.rf.clone();
            move || read(&rf, 250)
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiter.is_finished());
        f.mem.open_gate();
        assert_eq!(slow.join().unwrap().unwrap(), expect(&f, 250));
        assert_eq!(waiter.join().unwrap().unwrap(), expect(&f, 250));
        assert_eq!(f.mem.requests(), 2);
        // blocks on disk but not verified yet (a new instance) are checked
        // locally: no network needed
        let g = fixture("localonly", 300, Mem::default(), true);
        let rf = g.rf.clone();
        assert_eq!(
            promptly(move || local_only(|| read(&rf, 250).unwrap())),
            Some(expect(&g, 250))
        );
        assert_eq!(g.mem.requests(), 0);
    }
}
