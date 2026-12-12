//! Process-wide bound on the memory held by open packages.
//!
//! An open package keeps decompressed blocks, decoded inodes, directory
//! listings and its block hash table in memory. Each package bounds its own
//! caches, but a caller touching files in many packages would still make
//! the process grow with the number of packages it touched until they are
//! unloaded for being idle. So everything an open package holds is charged
//! to one counter here, and when the counter passes the budget the thread
//! that pushed it over (once it released its own locks) reclaims:
//!
//! 1. the block caches of the least recently used packages, coldest first
//!    (they are read again from the local cache file when needed);
//! 2. if that is not enough, packages are closed entirely, coldest first,
//!    as [`Db::unload_idle`](crate::Db::unload_idle) does (but the
//!    [`KEEP_OPEN`] most recently used, unless idle for a couple of
//!    seconds, so that the packages in active use are not closed and
//!    reopened in a loop):
//!    their tables are reloaded from the local cache file on next use, with
//!    the same inode numbers.
//!
//! Reclaiming goes down to 7/8 of the budget, so it runs once per budget/8
//! bytes of new cache at most. Only one thread reclaims at a time; others
//! carry on (memory may pass the budget by what they insert meanwhile). The
//! hot read path (cache hits) never touches anything here but one atomic
//! load (the use clock, see `clock`).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::sync::LockExt as _;

/// Most recently used packages that reclaiming closes only once idle for a
/// couple of seconds (it closes the others whatever their last use).
const KEEP_OPEN: usize = 16;

/// Default budget: 256 MiB.
pub const DEFAULT_CACHE_BUDGET: u64 = 256 << 20;

/// Bytes charged by open packages.
static USED: AtomicUsize = AtomicUsize::new(0);
/// The budget, bytes.
static LIMIT: AtomicUsize = AtomicUsize::new(DEFAULT_CACHE_BUDGET as usize);
/// Reclaim when the charge passes this: the budget, or more when the last
/// reclaim could not get under it (what is left is in use), so that a full
/// budget does not make every cache miss scan every package.
static TRIGGER: AtomicUsize = AtomicUsize::new(DEFAULT_CACHE_BUDGET as usize);
/// Second (since the Unix epoch) of the last reclaim: over budget, one
/// runs at least once a second, as packages become idle enough to close.
static LAST_RECLAIM: AtomicU64 = AtomicU64::new(0);
/// Use clock: ticks on every charge (a cache miss somewhere); packages
/// stamp themselves with it when used, which orders them for reclaiming.
static CLOCK: AtomicU64 = AtomicU64::new(1);

/// Set the memory budget for open packages, in bytes, for the whole
/// process: block caches, decoded tables and listings of every open
/// package together. Past it, the least recently used packages give up
/// their caches, then the least recently used packages are closed (and
/// reopened from the local cache when next used). The default is
/// [`DEFAULT_CACHE_BUDGET`] (256 MiB). A budget smaller than what the
/// packages in active use need makes them re-read and decompress blocks
/// more often, but reads stay correct.
pub fn set_cache_budget(bytes: u64) {
    let b = usize::try_from(bytes).unwrap_or(usize::MAX);
    LIMIT.store(b, Ordering::Relaxed);
    TRIGGER.store(b, Ordering::Relaxed);
    LAST_RECLAIM.store(0, Ordering::Relaxed);
    maybe_reclaim();
}

/// The memory budget for open packages (see [`set_cache_budget`]).
pub fn cache_budget() -> u64 {
    LIMIT.load(Ordering::Relaxed) as u64
}

/// Memory currently held by open packages, in bytes (an estimate of what
/// their caches and tables hold, counted against [`cache_budget`]).
pub fn cache_used() -> u64 {
    USED.load(Ordering::Relaxed) as u64
}

/// The current use clock.
pub(crate) fn clock() -> u64 {
    CLOCK.load(Ordering::Relaxed)
}

/// An amount charged to the budget; released when dropped, so whatever
/// holds it can't leak charges.
#[derive(Debug, Default)]
pub(crate) struct Charge(usize);

impl Charge {
    pub(crate) fn new(n: usize) -> Charge {
        let mut c = Charge(0);
        c.add(n);
        c
    }

    /// Charge `n` more bytes. The caller should call [`maybe_reclaim`] once
    /// it holds no lock.
    pub(crate) fn add(&mut self, n: usize) {
        if n > 0 {
            self.0 += n;
            USED.fetch_add(n, Ordering::Relaxed);
            CLOCK.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Release `n` bytes (at most what is charged).
    pub(crate) fn sub(&mut self, n: usize) {
        let n = n.min(self.0);
        if n > 0 {
            self.0 -= n;
            USED.fetch_sub(n, Ordering::Relaxed);
        }
    }

    pub(crate) fn get(&self) -> usize {
        self.0
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.sub(self.0);
    }
}

/// Something holding charged memory that can give some back.
pub(crate) trait Reclaim: Send + Sync {
    /// [`clock`] when last used.
    fn stamp(&self) -> u64;
    /// Drop cached blocks, least recently used first, until `want` bytes
    /// are released (or nothing is left to drop): returns the bytes
    /// released. Must not wait long for locks.
    fn shrink(&self, want: usize) -> usize;
    /// Close entirely if not used since `before` (seconds since the Unix
    /// epoch; `u64::MAX`: whenever used); returns whether it was closed.
    /// Must not wait long for locks.
    fn close_if_idle(&self, before: u64) -> bool;
}

struct Registry {
    list: Vec<Weak<dyn Reclaim>>,
    /// Length after the last pruning of dead entries.
    pruned: usize,
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    list: Vec::new(),
    pruned: 0,
});
/// Held by the thread reclaiming.
static RECLAIMING: Mutex<()> = Mutex::new(());

/// Make `r` a candidate for reclaiming, for as long as it lives.
pub(crate) fn register(r: Weak<dyn Reclaim>) {
    let mut reg = REGISTRY.lock_or_recover();
    // dead entries are dropped whenever the list doubled since the last
    // time: amortized O(1)
    if reg.list.len() >= 2 * reg.pruned.max(16) {
        reg.list.retain(|w| w.strong_count() > 0);
        reg.pruned = reg.list.len();
    }
    reg.list.push(r);
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Reclaim if over budget. Call after charging, holding no lock that a
/// [`Reclaim`] implementation takes.
pub(crate) fn maybe_reclaim() {
    let used = USED.load(Ordering::Relaxed);
    if used <= LIMIT.load(Ordering::Relaxed) {
        return;
    }
    if used > TRIGGER.load(Ordering::Relaxed) || LAST_RECLAIM.load(Ordering::Relaxed) != now_secs()
    {
        reclaim();
    }
}

/// Reclaim from `victims` (with their stamps) while `over()` (bytes over
/// the target) is not 0: block caches first, coldest first, then closing
/// them, but the [`KEEP_OPEN`] hottest only if idle since before `before`
/// (seconds since the Unix epoch).
fn reclaim_from(victims: &mut [(u64, Arc<dyn Reclaim>)], over: impl Fn() -> usize, before: u64) {
    victims.sort_by_key(|v| v.0);
    for (_, v) in victims.iter() {
        let want = over();
        if want == 0 {
            return;
        }
        v.shrink(want);
    }
    let hot = victims.len().saturating_sub(KEEP_OPEN);
    for (i, (_, v)) in victims.iter().enumerate() {
        if over() == 0 {
            return;
        }
        v.close_if_idle(if i < hot { u64::MAX } else { before });
    }
}

/// Bring the charge back under 7/8 of the budget (see the module doc).
/// Returns at once if another thread is at it.
pub(crate) fn reclaim() {
    let Ok(_busy) = RECLAIMING.try_lock() else {
        return;
    };
    let limit = LIMIT.load(Ordering::Relaxed);
    let target = limit - limit / 8;
    let mut victims: Vec<(u64, Arc<dyn Reclaim>)> = {
        let mut reg = REGISTRY.lock_or_recover();
        reg.list.retain(|w| w.strong_count() > 0);
        reg.pruned = reg.list.len();
        reg.list
            .iter()
            .filter_map(Weak::upgrade)
            .map(|r| (r.stamp(), r))
            .collect()
    };
    let over = || USED.load(Ordering::Relaxed).saturating_sub(target);
    // the hottest packages are closed only when not used in this second or
    // the previous one
    reclaim_from(&mut victims, over, now_secs().saturating_sub(1));
    LAST_RECLAIM.store(now_secs(), Ordering::Relaxed);
    let used = USED.load(Ordering::Relaxed);
    TRIGGER.store(limit.max(used.saturating_add(limit / 8)), Ordering::Relaxed);
    // the victims are released here, without the registry lock: a package
    // dropped meanwhile is freed (and uncharged) now
    drop(victims);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Serializes the tests that change the process-wide budget (or depend
    /// on it), and restores the default when done.
    pub(crate) fn budget_lock() -> impl Drop {
        static LOCK: Mutex<()> = Mutex::new(());
        struct Restore(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);
        impl Drop for Restore {
            fn drop(&mut self) {
                set_cache_budget(DEFAULT_CACHE_BUDGET);
            }
        }
        Restore(LOCK.lock_or_recover())
    }

    #[test]
    fn charges_balance() {
        let mut c = Charge::new(100);
        c.add(50);
        c.sub(30);
        assert_eq!(c.get(), 120);
        // never releases more than it holds
        c.sub(1000);
        assert_eq!(c.get(), 0);
        c.add(7);
        assert_eq!(c.get(), 7);
        let t = clock();
        c.add(1);
        assert!(clock() > t, "charging ticks the use clock");
    }

    struct Fake {
        stamp: u64,
        held: Mutex<usize>,
        idle: bool,
        closed: std::sync::atomic::AtomicBool,
    }

    impl Reclaim for Fake {
        fn stamp(&self) -> u64 {
            self.stamp
        }
        fn shrink(&self, want: usize) -> usize {
            let mut h = self.held.lock_or_recover();
            let n = want.min(*h / 2);
            *h -= n;
            n
        }
        fn close_if_idle(&self, before: u64) -> bool {
            assert!(before == 42 || before == u64::MAX);
            let close = self.idle || before == u64::MAX;
            if close {
                self.closed.store(true, Ordering::Relaxed);
                *self.held.lock_or_recover() = 0;
            }
            close
        }
    }

    #[test]
    fn reclaims_coldest_first_then_closes_idle() {
        let mk = |stamp, idle| {
            Arc::new(Fake {
                stamp,
                held: Mutex::new(1000),
                idle,
                closed: Default::default(),
            })
        };
        let fakes = [mk(3, false), mk(1, true), mk(2, false)];
        let total = || {
            fakes
                .iter()
                .map(|f| *f.held.lock_or_recover())
                .sum::<usize>()
        };
        let mut victims: Vec<(u64, Arc<dyn Reclaim>)> = fakes
            .iter()
            .map(|f| (f.stamp, f.clone() as Arc<dyn Reclaim>))
            .collect();
        // 600 over: the coldest (stamp 1) gives half of its 1000, then
        // the next one 100, the hottest nothing; nobody is closed
        reclaim_from(&mut victims, || total().saturating_sub(2400), 42);
        let held: Vec<usize> = fakes.iter().map(|f| *f.held.lock_or_recover()).collect();
        assert_eq!(held, [1000, 500, 900]);
        assert!(fakes.iter().all(|f| !f.closed.load(Ordering::Relaxed)));
        // far over: every cache halves, then the idle one is closed
        reclaim_from(&mut victims, || total().saturating_sub(1000), 42);
        assert!(fakes[1].closed.load(Ordering::Relaxed));
        assert!(!fakes[0].closed.load(Ordering::Relaxed));
        let held: Vec<usize> = fakes.iter().map(|f| *f.held.lock_or_recover()).collect();
        assert_eq!(held, [500, 0, 450]);
    }

    #[test]
    fn the_hottest_stay_open_unless_idle() {
        let fakes: Vec<Arc<Fake>> = (0..KEEP_OPEN as u64 + 4)
            .map(|i| {
                Arc::new(Fake {
                    stamp: i,
                    held: Mutex::new(1000),
                    idle: false,
                    closed: Default::default(),
                })
            })
            .collect();
        let mut victims: Vec<(u64, Arc<dyn Reclaim>)> = fakes
            .iter()
            .rev()
            .map(|f| (f.stamp, f.clone() as Arc<dyn Reclaim>))
            .collect();
        // more than everything: the 4 coldest are closed, the others not
        // (they are in use)
        reclaim_from(&mut victims, || usize::MAX, 42);
        let closed: Vec<bool> = fakes
            .iter()
            .map(|f| f.closed.load(Ordering::Relaxed))
            .collect();
        assert!(closed[..4].iter().all(|&c| c), "{closed:?}");
        assert!(closed[4..].iter().all(|&c| !c), "{closed:?}");
    }

    #[test]
    fn registry_prunes_dead_entries() {
        for _ in 0..100 {
            let f: Arc<dyn Reclaim> = Arc::new(Fake {
                stamp: 0,
                held: Mutex::new(0),
                idle: false,
                closed: Default::default(),
            });
            register(Arc::downgrade(&f));
        }
        let reg = REGISTRY.lock_or_recover();
        // other tests register live packages meanwhile; dead fakes are
        // dropped whenever the list doubles
        assert!(reg.list.len() < 2 * reg.pruned.max(16) + 1);
    }
}
