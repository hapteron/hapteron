use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};

use crate::{Digest, Domain, Memory, Status};

/// Something to remember. It counts only after it was applied to the memory, for example with [`Registry::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "this counts only after it was applied"]
pub enum Change {
    /// An authority ended all grants and streams of the epochs before this one.
    Epoch {
        /// Its hash.
        authority: Digest,
        /// The new epoch.
        epoch: u64,
    },
    /// The evidence of a grant was checked. The grantee may now be named by its hash.
    Recorded {
        /// The digest of the grant.
        digest: Digest,
        /// The last second in which it counts.
        until: u64,
        /// The authority that got the grant, in full.
        grantee: Vec<u8>,
    },
    /// A grant or a stream is over.
    Revoked {
        /// The digest of the statement.
        digest: Digest,
    },
    /// An authority that others may now name by its hash.
    Known {
        /// In full.
        authority: Vec<u8>,
    },
}

/// Remembers grants and revocations, in memory.
#[derive(Clone, Default)]
pub struct Registry {
    epochs: BTreeMap<Digest, u64>,
    revoked: BTreeSet<Digest>,
    /// The end of each recorded grant, and the hash of its grantee.
    recorded: BTreeMap<Digest, (u64, Digest)>,
    known: BTreeMap<Digest, Vec<u8>>,
    /// The grantees of the recorded grants, and how many grants each of them has.
    grantees: BTreeMap<Digest, (Vec<u8>, usize)>,
    version: u64,
}

impl Registry {
    /// Nothing is recorded and nothing is revoked.
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember something, and say whether it was new. A revocation is never undone, and an epoch never goes back, so
    /// it does not matter if changes arrive twice or in another order.
    pub fn apply(&mut self, domain: &Domain, change: &Change) -> bool {
        match change {
            Change::Epoch { authority, epoch } => {
                if self.epoch(authority) >= *epoch {
                    return false;
                }
                self.epochs.insert(*authority, *epoch);
                self.version += 1;
            }
            Change::Revoked { digest } => {
                if !self.revoked.insert(*digest) {
                    return false;
                }
                self.drop_grant(digest);
                self.version += 1;
            }
            Change::Recorded { digest, until, grantee } => {
                if self.status(digest) != Status::Unknown {
                    return false;
                }
                let id = domain.id(grantee);
                self.recorded.insert(*digest, (*until, id));
                self.grantees.entry(id).or_insert_with(|| (grantee.clone(), 0)).1 += 1;
            }
            Change::Known { authority } => {
                return self.known.insert(domain.id(authority), authority.clone()).is_none();
            }
        }
        true
    }

    /// Forget the grants that ended before this second, and say how many there were. They do not count any more, so
    /// this changes no answer. Revocations and epochs are never forgotten.
    pub fn drop_ended(&mut self, now: u64) -> usize {
        let ended: Vec<Digest> = self.recorded.iter().filter(|(_, (until, _))| *until < now).map(|(d, _)| *d).collect();
        ended.iter().for_each(|d| self.drop_grant(d));
        ended.len()
    }

    fn drop_grant(&mut self, digest: &Digest) {
        let Some((_, id)) = self.recorded.remove(digest) else { return };
        if let Some((_, grants)) = self.grantees.get_mut(&id) {
            *grants -= 1;
            if *grants == 0 {
                self.grantees.remove(&id);
            }
        }
    }

    /// How many grants are recorded.
    pub fn grants(&self) -> usize {
        self.recorded.len()
    }

    /// Everything that is remembered. Applied to an empty registry, it makes the same one again.
    pub fn changes(&self) -> impl Iterator<Item = Change> + '_ {
        let epochs = self.epochs.iter().map(|(a, e)| Change::Epoch { authority: *a, epoch: *e });
        let revoked = self.revoked.iter().map(|d| Change::Revoked { digest: *d });
        let known = self.known.values().map(|a| Change::Known { authority: a.clone() });
        let recorded = self.recorded.iter().filter_map(|(digest, (until, id))| {
            let grantee = self.grantees.get(id)?.0.clone();
            Some(Change::Recorded { digest: *digest, until: *until, grantee })
        });
        epochs.chain(revoked).chain(known).chain(recorded)
    }
}

impl Memory for Registry {
    fn epoch(&self, authority: &[u8]) -> u64 {
        Digest::new(authority).ok().and_then(|a| self.epochs.get(&a).copied()).unwrap_or(0)
    }
    fn status(&self, digest: &[u8]) -> Status {
        let Ok(d) = Digest::new(digest) else { return Status::Unknown };
        if self.revoked.contains(&d) {
            Status::Revoked
        } else if self.recorded.contains_key(&d) {
            Status::Recorded
        } else {
            Status::Unknown
        }
    }
    fn known(&self, id: &[u8]) -> Option<Vec<u8>> {
        let id = Digest::new(id).ok()?;
        self.known.get(&id).or_else(|| self.grantees.get(&id).map(|(a, _)| a)).cloned()
    }
    fn version(&self) -> Option<u64> {
        Some(self.version)
    }
}
