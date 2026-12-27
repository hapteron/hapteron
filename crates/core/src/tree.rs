use alloc::vec::Vec;

use crate::{Digest, Hash, domain::run};

/// One hash for a whole list, in the shape of RFC 9162. Whoever shows an entry and the hashes along its way to the root
/// proves that the entry is in the list.
pub struct Tree {
    /// The hashes of the entries, then of pairs of them, and so on up to the root.
    levels: Vec<Vec<Digest>>,
}

pub(crate) fn node(hash: &dyn Hash, left: &[u8], right: &[u8]) -> Digest {
    run(hash, &[&[1], left, right])
}

fn above(hash: &dyn Hash, level: &[Digest]) -> Vec<Digest> {
    level.chunks(2).map(|pair| if let [l, r] = pair { node(hash, l, r) } else { pair[0] }).collect()
}

impl Tree {
    /// The tree over these entries.
    pub fn new(hash: &dyn Hash, entries: &[&[u8]]) -> Self {
        Self::of_leaves(hash, entries.iter().map(|e| run(hash, &[&[0], e])).collect())
    }

    pub(crate) fn of_leaves(hash: &dyn Hash, leaves: Vec<Digest>) -> Self {
        let leaves = if leaves.is_empty() { alloc::vec![run(hash, &[&[0]])] } else { leaves };
        let mut levels = alloc::vec![leaves];
        while let Some(last) = levels.last().filter(|l| l.len() > 1) {
            let next = above(hash, last);
            levels.push(next);
        }
        Tree { levels }
    }

    /// The hashes of the entries. An empty list has the hash of nothing here.
    pub(crate) fn leaves(&self) -> &[Digest] {
        &self.levels[0]
    }

    /// The hash of the whole list.
    pub fn root(&self) -> Digest {
        self.levels[self.levels.len() - 1][0]
    }

    /// The hashes along the way of entry `i`, from the entry upwards, and for each whether the way comes from the right.
    pub fn path(&self, i: usize) -> impl Iterator<Item = (bool, Digest)> + '_ {
        self.levels.iter().enumerate().filter_map(move |(up, level)| {
            let i = i >> up;
            level.get(i ^ 1).map(|d| (i & 1 == 1, *d))
        })
    }
}

/// For entry `i` of `n`: whether the way comes from the right, from the entry upwards. The caller makes sure that `i < n`.
pub(crate) fn sides(i: u64, n: u64) -> impl Iterator<Item = bool> {
    let (mut i, mut last) = (i, n - 1);
    core::iter::from_fn(move || {
        while last > 0 {
            let (side, alone) = (i & 1 == 1, i == last && i & 1 == 0);
            i >>= 1;
            last >>= 1;
            if !alone {
                return Some(side);
            }
        }
        None
    })
}

/// Where the way from a leaf leads, or nothing if there are too few or too many hashes for entry `i` of `n`.
pub(crate) fn climb(hash: &dyn Hash, leaf: Digest, i: u64, n: u64, hashes: &[u8]) -> Option<Digest> {
    let mut hashes = hashes.chunks(hash.width());
    let mut at = leaf;
    for right in sides(i, n) {
        let other = hashes.next().filter(|h| h.len() == hash.width())?;
        at = if right { node(hash, other, &at) } else { node(hash, &at, other) };
    }
    hashes.next().is_none().then_some(at)
}
