//! Version-aware ordering of package names.
//!
//! * [`collated_version`] produces index keys: each run of digits is prefixed
//!   with a byte `0x7f + run length`, so byte order equals version order and
//!   digit runs sort after letters.
//! * [`natural_cmp`] compares two names the same way for display sorting.

use std::cmp::Ordering;

/// Collation key of `v` for indexing. Runs longer than 33 digits are split (matching the Go implementation).
pub fn collated_version(v: &str) -> Vec<u8> {
    let mut r = Vec::with_capacity(v.len() + 8);
    r.extend(collated(v.bytes()));
    r
}

/// The bytes of [`collated_version`] of everything `src` yields, made as
/// they are read: keys are compared or built without allocating.
pub(crate) fn collated<I: Iterator<Item = u8> + Clone>(src: I) -> Collated<I> {
    Collated { src, run: 0 }
}

/// Iterator returned by [`collated`].
#[derive(Clone)]
pub(crate) struct Collated<I> {
    src: I,
    /// Digits of the current run still to be given.
    run: u8,
}

impl<I: Iterator<Item = u8> + Clone> Iterator for Collated<I> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        if self.run > 0 {
            self.run -= 1;
            return self.src.next();
        }
        let mut ahead = self.src.clone();
        let b = ahead.next()?;
        if !b.is_ascii_digit() {
            self.src = ahead;
            return Some(b);
        }
        // a run of digits: its length first (at most 33, the rest is
        // another run), then the digits as they are
        let mut n = 1;
        while n < 33 && ahead.next().is_some_and(|c| c.is_ascii_digit()) {
            n += 1;
        }
        self.run = n;
        Some(0x7f + n)
    }
}

/// Compare `a` and `b` as their [`collated_version`] keys compare.
pub(crate) fn cmp_collated(a: &str, b: &str) -> Ordering {
    collated(a.bytes()).cmp(collated(b.bytes()))
}

/// Bytes kept inline by a [`Key`]: package names are far shorter.
const KEY_INLINE: usize = 256;

/// A collation key built on the stack (on the heap only past
/// [`KEY_INLINE`] bytes), for looking up the index without allocating.
pub(crate) struct Key {
    len: usize,
    inline: [u8; KEY_INLINE],
    heap: Vec<u8>,
}

impl Key {
    fn new() -> Key {
        Key {
            len: 0,
            inline: [0; KEY_INLINE],
            heap: Vec::new(),
        }
    }

    /// The collation key of the concatenation of `parts`.
    pub(crate) fn of(parts: &[&str]) -> Key {
        let mut k = Key::new();
        if let [one] = parts {
            k.collate(one.as_bytes());
        } else {
            // a run of digits may go on from one part to the next
            let mut raw = Key::new();
            for p in parts {
                raw.extend(p.as_bytes());
            }
            k.collate(raw.as_bytes());
        }
        k
    }

    /// Append the collation key of `v` (as [`collated_version`]).
    fn collate(&mut self, v: &[u8]) {
        let mut i = 0;
        while i < v.len() {
            let start = i;
            while i < v.len() && !v[i].is_ascii_digit() {
                i += 1;
            }
            self.extend(&v[start..i]);
            if i == v.len() {
                break;
            }
            let mut n = 1;
            while n < 33 && i + n < v.len() && v[i + n].is_ascii_digit() {
                n += 1;
            }
            self.push(0x7f + n as u8);
            self.extend(&v[i..i + n]);
            i += n;
        }
    }

    fn extend(&mut self, b: &[u8]) {
        if self.heap.is_empty() && self.len + b.len() <= KEY_INLINE {
            self.inline[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
        } else {
            for &x in b {
                self.push(x);
            }
        }
    }

    /// Append a raw byte (not collated).
    pub(crate) fn push(&mut self, b: u8) {
        if self.len < KEY_INLINE {
            self.inline[self.len] = b;
        } else {
            if self.heap.is_empty() {
                self.heap.extend_from_slice(&self.inline);
            }
            self.heap.push(b);
        }
        self.len += 1;
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.heap.is_empty() {
            &self.inline[..self.len]
        } else {
            &self.heap
        }
    }
}

/// Natural ("version") order: numbers compare numerically (leading zeros
/// ignored), and digits sort after any other character.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    loop {
        match (i < a.len(), j < b.len()) {
            (false, false) => return Ordering::Equal,
            (false, true) => return Ordering::Less,
            (true, false) => return Ordering::Greater,
            _ => {}
        }
        let (ca, cb) = (a[i], b[j]);
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let run = |s: &[u8], mut p: usize| {
                // skip leading zeros, keeping at least one digit
                while p + 1 < s.len() && s[p] == b'0' && s[p + 1].is_ascii_digit() {
                    p += 1;
                }
                let st = p;
                while p < s.len() && s[p].is_ascii_digit() {
                    p += 1;
                }
                (st, p)
            };
            let (sa, ea) = run(a, i);
            let (sb, eb) = run(b, j);
            let ord = (ea - sa)
                .cmp(&(eb - sb))
                .then_with(|| a[sa..ea].cmp(&b[sb..eb]));
            if ord != Ordering::Equal {
                return ord;
            }
            i = ea;
            j = eb;
            continue;
        }
        if ca == cb {
            i += 1;
            j += 1;
            continue;
        }
        if cb.is_ascii_digit() {
            return Ordering::Less;
        }
        if ca.is_ascii_digit() {
            return Ordering::Greater;
        }
        return ca.cmp(&cb);
    }
}

/// Sort names in natural order.
pub fn natural_sort(list: &mut [String]) {
    list.sort_by(|a, b| natural_cmp(a, b));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sorted(v: &[&str]) -> Vec<String> {
        let mut l: Vec<String> = v.iter().map(|s| s.to_string()).collect();
        natural_sort(&mut l);
        l
    }

    #[test]
    fn natsort() {
        assert_eq!(
            sorted(&[
                "media-video.ffmpeg.libs.5.1.3.linux.amd64",
                "media-video.ffmpeg.libs.5.0.1.linux.amd64"
            ])[0],
            "media-video.ffmpeg.libs.5.0.1.linux.amd64"
        );
        assert_eq!(sorted(&["foo00001", "foo002"])[0], "foo00001");
        assert_eq!(sorted(&["foo10", "foo01"])[0], "foo01");
        assert_eq!(sorted(&["foo10", "foo1"])[0], "foo1");
        assert_eq!(sorted(&["a.1", "a.b"])[0], "a.b");
    }

    #[test]
    fn collation() {
        assert_eq!(collated_version("a1"), b"a\x801");
        assert_eq!(collated_version("x.42.y"), b"x.\x8142.y");
        assert!(collated_version("core.1.2.9") < collated_version("core.1.2.10"));
        assert!(collated_version("core.a") < collated_version("core.1"));
        // a 34-digit run is split into 33 + 1
        let k = collated_version(&"1".repeat(34));
        assert_eq!(k[0], 0x7f + 33);
        assert_eq!(k[34], 0x80);
    }

    #[test]
    fn lazy_collation_matches() {
        let names = [
            "",
            "a",
            "1",
            "x.42.y",
            "core.1.2.10",
            "dev-lang.python.core.3.12.8.linux.amd64",
            "007a",
            "a.b.libs12.1.0",
            &"9".repeat(70),
            &format!("p{}q{}", "1".repeat(33), "2".repeat(34)),
            "caf\u{e9}.1",
        ];
        for a in names {
            let want = collated_version(a);
            assert_eq!(collated(a.bytes()).collect::<Vec<_>>(), want, "{a}");
            assert_eq!(Key::of(&[a]).as_bytes(), want, "{a}");
            for b in names {
                assert_eq!(
                    cmp_collated(a, b),
                    want.cmp(&collated_version(b)),
                    "{a} vs {b}"
                );
                // parts are collated as one string: a run may cross them
                let joined = format!("{a}{b}");
                assert_eq!(Key::of(&[a, b]).as_bytes(), collated_version(&joined));
            }
        }
        // past the inline buffer
        let long = format!("{}.1", "x".repeat(400));
        let mut k = Key::of(&[&long]);
        k.push(0xff);
        let mut want = collated_version(&long);
        want.push(0xff);
        assert_eq!(k.as_bytes(), want);
    }
}
