//! Locks that survive a panic in another thread.
//!
//! A panic while a lock is held poisons it, and `lock().unwrap()` would then
//! fail every later user: one bug hit by one request would take down every
//! request touching the same package, then the whole daemon. The data
//! behind these locks stays usable after a panic (block maps are verified
//! against hashes anyway, caches are caches), so the guard is recovered.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

pub(crate) trait LockExt<T> {
    fn lock_or_recover(&self) -> MutexGuard<'_, T>;
}

impl<T> LockExt<T> for Mutex<T> {
    fn lock_or_recover(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|e| e.into_inner())
    }
}

pub(crate) trait RwLockExt<T> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T>;
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T>;
}

impl<T> RwLockExt<T> for RwLock<T> {
    fn read_or_recover(&self) -> RwLockReadGuard<'_, T> {
        self.read().unwrap_or_else(|e| e.into_inner())
    }
    fn write_or_recover(&self) -> RwLockWriteGuard<'_, T> {
        self.write().unwrap_or_else(|e| e.into_inner())
    }
}

/// A value read far more often than it is replaced (a database index, the
/// channel), readable from many threads at once without contention.
///
/// A plain `RwLock` takes a read lock with an atomic update of one shared
/// word: with many threads reading, that cache line moves from core to
/// core on every read and readers slow each other down although none
/// waits for another. Here each thread reads through one of several
/// copies of the lock (each on its own cache line, picked per thread), all
/// holding the same `Arc`; replacing the value updates every copy in turn.
///
/// A replacement is seen by every read that starts after
/// [`Published::replace`] returns; reads in progress finish with the value
/// they started with.
pub(crate) struct Published<T> {
    shards: Box<[Shard<T>]>,
    /// Replacements, one at a time.
    write: Mutex<()>,
}

/// One copy of the lock, alone on its cache line (128 bytes: adjacent line
/// prefetching pairs lines on x86).
#[repr(align(128))]
struct Shard<T>(RwLock<Arc<T>>);

/// A read of a [`Published`] value.
pub(crate) struct Snapshot<'a, T>(RwLockReadGuard<'a, Arc<T>>);

impl<T> std::ops::Deref for Snapshot<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

/// Number of lock copies: a power of two, about one per CPU.
fn shard_count() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(8, |n| n.get())
            .next_power_of_two()
            .clamp(4, 64)
    })
}

/// This thread's lock copy number (threads are numbered as they first
/// read: consecutive threads use different copies).
fn thread_shard() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static SHARD: usize = NEXT.fetch_add(1, Ordering::Relaxed);
    }
    SHARD.with(|s| *s)
}

impl<T> Published<T> {
    pub(crate) fn new(value: T) -> Self {
        let value = Arc::new(value);
        Published {
            shards: (0..shard_count())
                .map(|_| Shard(RwLock::new(value.clone())))
                .collect(),
            write: Mutex::new(()),
        }
    }

    /// Read the current value. Hold the result briefly: a replacement waits
    /// for it (use [`Published::load`] for long work).
    pub(crate) fn read(&self) -> Snapshot<'_, T> {
        let s = &self.shards[thread_shard() & (self.shards.len() - 1)];
        Snapshot(s.0.read_or_recover())
    }

    /// The current value, kept as long as needed (a replacement does not
    /// wait for it).
    pub(crate) fn load(&self) -> Arc<T> {
        Arc::clone(&self.read().0)
    }

    /// Make `value` the current value; returns the previous one.
    pub(crate) fn replace(&self, value: Arc<T>) -> Arc<T> {
        let _w = self.write.lock_or_recover();
        self.set(value)
    }

    /// Replace the value by `f` of the current one, with no other
    /// replacement in between.
    pub(crate) fn update(&self, f: impl FnOnce(&T) -> T) {
        let _w = self.write.lock_or_recover();
        let current = Arc::clone(&self.shards[0].0.read_or_recover());
        self.set(Arc::new(f(&current)));
    }

    /// Store `value` in every copy (with `write` held).
    fn set(&self, value: Arc<T>) -> Arc<T> {
        // the copies all held the same value: the last one is dropped by
        // the caller, outside of the locks
        let mut old = Vec::with_capacity(self.shards.len());
        for s in self.shards.iter() {
            old.push(std::mem::replace(
                &mut *s.0.write_or_recover(),
                value.clone(),
            ));
        }
        old.pop().expect("at least one copy")
    }
}

/// Items of an [`AppendVec`] per segment, for the first one (each next
/// segment is twice as large).
const SEGMENT_BASE: usize = 32;
/// Segments of an [`AppendVec`]: room for `SEGMENT_BASE * (2^28 - 1)` items,
/// more than a `u32` can number.
const SEGMENTS: usize = 28;

/// A vector that only grows, whose items are read without any lock: an
/// item, once pushed, stays at the same place (and the same address) for
/// the life of the vector. Pushes are serialized by an internal lock.
pub(crate) struct AppendVec<T> {
    /// Segment `k` holds `SEGMENT_BASE << k` items, allocated when the
    /// first of them is pushed.
    segments: [OnceLock<Box<[OnceLock<T>]>>; SEGMENTS],
    /// Number of items pushed (each is set before this counts it).
    len: AtomicUsize,
    push: Mutex<()>,
}

impl<T> Default for AppendVec<T> {
    fn default() -> Self {
        AppendVec {
            segments: std::array::from_fn(|_| OnceLock::new()),
            len: AtomicUsize::new(0),
            push: Mutex::new(()),
        }
    }
}

/// (segment, index in segment) of item `i`.
fn segment_of(i: usize) -> (usize, usize) {
    let j = i / SEGMENT_BASE + 1;
    let seg = (usize::BITS - 1 - j.leading_zeros()) as usize;
    (seg, i - SEGMENT_BASE * ((1 << seg) - 1))
}

impl<T> AppendVec<T> {
    pub(crate) fn len(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    /// Item `i`, if pushed.
    pub(crate) fn get(&self, i: usize) -> Option<&T> {
        if i >= self.len() {
            return None;
        }
        let (seg, at) = segment_of(i);
        self.segments[seg].get()?.get(at)?.get()
    }

    /// Add `value` at the end; returns its index.
    pub(crate) fn push(&self, value: T) -> usize {
        let _g = self.push.lock_or_recover();
        let i = self.len.load(Ordering::Relaxed);
        let (seg, at) = segment_of(i);
        assert!(seg < SEGMENTS, "AppendVec full");
        let segment = self.segments[seg]
            .get_or_init(|| (0..SEGMENT_BASE << seg).map(|_| OnceLock::new()).collect());
        if segment[at].set(value).is_err() {
            unreachable!("pushes are serialized: item {i} is new");
        }
        self.len.store(i + 1, Ordering::Release);
        i
    }

    /// The number of items, from the start, for which `pred` holds: `pred`
    /// must hold for some first items and no others (a binary search,
    /// as [`slice::partition_point`]).
    pub(crate) fn partition_point(&self, mut pred: impl FnMut(&T) -> bool) -> usize {
        let len = self.len();
        let Some(last) = len.checked_sub(1) else {
            return 0;
        };
        // from the last segment, which holds about half of the items, back
        // to the first one whose first item holds
        for seg in (0..=segment_of(last).0).rev() {
            let base = SEGMENT_BASE * ((1 << seg) - 1);
            let Some(segment) = self.segments[seg].get() else {
                continue;
            };
            let segment = &segment[..segment.len().min(len - base)];
            if segment
                .first()
                .and_then(OnceLock::get)
                .is_some_and(&mut pred)
            {
                return base + segment.partition_point(|c| c.get().is_some_and(&mut pred));
            }
        }
        0
    }

    /// The items pushed so far, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        (0..self.len()).filter_map(|i| self.get(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poisoned_locks_are_recovered() {
        let m = std::sync::Arc::new(Mutex::new(1));
        let r = std::sync::Arc::new(RwLock::new(2));
        let (m2, r2) = (m.clone(), r.clone());
        let _ = std::thread::spawn(move || {
            let _g = m2.lock().unwrap();
            let _w = r2.write().unwrap();
            panic!("poison both");
        })
        .join();
        assert!(m.is_poisoned() && r.is_poisoned());
        *m.lock_or_recover() += 1;
        *r.write_or_recover() += 1;
        assert_eq!((*m.lock_or_recover(), *r.read_or_recover()), (2, 3));
    }

    #[test]
    fn segments_cover_every_index_once() {
        let mut expect = (0, 0);
        for i in 0..100_000 {
            let (seg, at) = segment_of(i);
            assert_eq!((seg, at), expect, "item {i}");
            expect = if at + 1 == SEGMENT_BASE << seg {
                (seg + 1, 0)
            } else {
                (seg, at + 1)
            };
        }
        // the last index a u32 can hold still has a segment
        assert!(segment_of(u32::MAX as usize).0 < SEGMENTS);
    }

    #[test]
    fn append_vec_reads_race_pushes() {
        let v = Arc::new(AppendVec::default());
        std::thread::scope(|s| {
            for _ in 0..4 {
                let v = &v;
                s.spawn(move || {
                    // whatever is counted is there, with its value
                    while v.len() < 5000 {
                        let n = v.len();
                        for i in (0..n).step_by(97) {
                            assert_eq!(v.get(i), Some(&(i * 3)));
                        }
                        assert_eq!(v.get(n + 100_000), None);
                    }
                });
            }
            for i in 0..5000 {
                assert_eq!(v.push(i * 3), i);
            }
        });
        assert_eq!(v.iter().count(), 5000);
        for x in [0, 1, 2, 3, 95, 96, 97, 3 * 4999, 3 * 4999 + 1, 20_000] {
            let expect = (0..5000).filter(|i| i * 3 < x).count();
            assert_eq!(v.partition_point(|&y| y < x), expect, "{x}");
        }
        assert_eq!(AppendVec::<u32>::default().partition_point(|_| true), 0);
        assert!(v.iter().enumerate().all(|(i, &x)| x == i * 3));
    }

    #[test]
    fn published_replacements_are_seen() {
        let p = Arc::new(Published::new(0u64));
        std::thread::scope(|s| {
            for _ in 0..8 {
                let p = &p;
                s.spawn(move || {
                    // never goes back
                    let mut last = 0;
                    while last < 1000 {
                        let v = *p.read();
                        assert!(v >= last);
                        last = v;
                    }
                });
            }
            for i in 1..=1000 {
                let old = p.replace(Arc::new(i));
                assert_eq!(*old, i - 1);
                // seen by every read from now on, from any thread
                let p = &p;
                s.spawn(move || assert!(*p.read() >= i)).join().unwrap();
            }
        });
        p.update(|v| v + 1);
        assert_eq!((*p.read(), *p.load()), (1001, 1001));
    }
}
