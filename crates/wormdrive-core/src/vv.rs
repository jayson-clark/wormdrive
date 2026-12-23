//! Version vectors (docs/internals/sync-model.md, "Version vectors").

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::ShortId;

/// How two version vectors relate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Causal {
    Equal,
    /// `self` happened before `other`: `other` has seen everything `self` has.
    Before,
    /// `self` happened after `other`.
    After,
    /// Neither has seen the other: a conflict unless the contents agree.
    Concurrent,
}

/// Maps each device that changed a path to how many changes of its we've seen.
/// Zero counters are never stored, so equal vectors are equal maps.
#[derive(Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VersionVector(BTreeMap<ShortId, u64>);

impl VersionVector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, id: ShortId) -> u64 {
        self.0.get(&id).copied().unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (ShortId, u64)> + '_ {
        self.0.iter().map(|(k, v)| (*k, *v))
    }

    /// Bump `id`'s counter: a change made on device `id`.
    #[cfg(test)]
    pub fn increment(&mut self, id: ShortId) {
        *self.0.entry(id).or_insert(0) += 1;
    }

    /// Advance `id`'s counter to at least `to` (and by at least one).
    pub fn advance(&mut self, id: ShortId, to: u64) {
        let c = self.0.entry(id).or_insert(0);
        *c = (*c + 1).max(to);
    }

    /// Lower `id`'s counter to `to`, if it's higher.
    pub fn limit(&mut self, id: ShortId, to: u64) {
        match self.0.get_mut(&id) {
            Some(_) if to == 0 => _ = self.0.remove(&id),
            Some(c) => *c = (*c).min(to),
            None => {}
        }
    }

    /// Element-wise maximum.
    pub fn merge(&mut self, other: &VersionVector) {
        for (k, v) in &other.0 {
            let e = self.0.entry(*k).or_insert(0);
            *e = (*e).max(*v);
        }
    }

    pub fn merged(&self, other: &VersionVector) -> Self {
        let mut v = self.clone();
        v.merge(other);
        v
    }

    pub fn compare(&self, other: &VersionVector) -> Causal {
        let mut less = false; // some counter of self is below other's
        let mut greater = false;
        let mut a = self.0.iter().peekable();
        let mut b = other.0.iter().peekable();
        loop {
            match (a.peek(), b.peek()) {
                (None, None) => break,
                (Some(_), None) => {
                    greater = true;
                    break;
                }
                (None, Some(_)) => {
                    less = true;
                    break;
                }
                (Some((ka, va)), Some((kb, vb))) => match ka.cmp(kb) {
                    Ordering::Less => {
                        greater = true;
                        a.next();
                    }
                    Ordering::Greater => {
                        less = true;
                        b.next();
                    }
                    Ordering::Equal => {
                        match va.cmp(vb) {
                            Ordering::Less => less = true,
                            Ordering::Greater => greater = true,
                            Ordering::Equal => {}
                        }
                        a.next();
                        b.next();
                    }
                },
            }
            if less && greater {
                return Causal::Concurrent;
            }
        }
        match (less, greater) {
            (false, false) => Causal::Equal,
            (true, false) => Causal::Before,
            (false, true) => Causal::After,
            (true, true) => Causal::Concurrent,
        }
    }

    /// `self ≤ other`: everything `self` has seen, `other` has too.
    pub fn le(&self, other: &VersionVector) -> bool {
        matches!(self.compare(other), Causal::Equal | Causal::Before)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("serializing a version vector can't fail")
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        postcard::from_bytes(b).ok()
    }
}

impl FromIterator<(ShortId, u64)> for VersionVector {
    fn from_iter<T: IntoIterator<Item = (ShortId, u64)>>(iter: T) -> Self {
        VersionVector(iter.into_iter().filter(|(_, v)| *v > 0).collect())
    }
}

impl fmt::Debug for VersionVector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        for (i, (k, v)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{k}:{v}")?;
        }
        f.write_str("}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vv(pairs: &[(u32, u64)]) -> VersionVector {
        pairs.iter().map(|(k, v)| (ShortId(*k), *v)).collect()
    }

    #[test]
    fn compare() {
        assert_eq!(vv(&[]).compare(&vv(&[])), Causal::Equal);
        assert_eq!(vv(&[(1, 1)]).compare(&vv(&[(1, 1)])), Causal::Equal);
        assert_eq!(vv(&[]).compare(&vv(&[(1, 1)])), Causal::Before);
        assert_eq!(vv(&[(1, 2)]).compare(&vv(&[(1, 1)])), Causal::After);
        assert_eq!(vv(&[(1, 1)]).compare(&vv(&[(2, 1)])), Causal::Concurrent);
        assert_eq!(vv(&[(1, 1), (2, 1)]).compare(&vv(&[(2, 1)])), Causal::After);
        assert_eq!(vv(&[(1, 1), (3, 1)]).compare(&vv(&[(2, 1), (3, 2)])), Causal::Concurrent);
        assert_eq!(vv(&[(2, 1)]).compare(&vv(&[(1, 1), (2, 1), (3, 1)])), Causal::Before);
        assert_eq!(vv(&[(1, 0)]), vv(&[]));
    }

    #[test]
    fn merge_and_increment() {
        let mut a = vv(&[(1, 2), (2, 1)]);
        a.merge(&vv(&[(2, 3), (3, 1)]));
        assert_eq!(a, vv(&[(1, 2), (2, 3), (3, 1)]));
        a.increment(ShortId(1));
        assert_eq!(a.get(ShortId(1)), 3);
        assert_eq!(VersionVector::from_bytes(&a.to_bytes()).unwrap(), a);
    }
}
