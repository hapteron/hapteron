use alloc::{collections::BTreeMap, vec::Vec};

use crate::{Digest, Domain, Kind, Memory, Refusal, Status, World};

/// Something to remember. It counts only after it was applied to the memory, for example with [`Registry::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use = "this counts only after it was applied"]
pub enum Change {
    /// An authority ended everything that it had signed before.
    Epoch {
        /// Its hash.
        authority: Digest,
        /// The new epoch.
        epoch: u64,
    },
    /// A grant was recorded, or a grant or a stream was revoked.
    Status {
        /// The digest of the statement.
        digest: Digest,
        /// What it is now.
        status: Status,
    },
    /// An authority that others may now name by its hash.
    Known {
        /// In full.
        authority: Vec<u8>,
    },
}

/// Requests to change what is remembered. Only the authority itself can do that, not one that it gave its word to. These
/// functions check the request and say what has to be remembered. They change nothing themselves.
impl World<'_> {
    /// `grantor` gave its word to the authority with the hash `grantee`. From then on the evidence need not be shown again.
    pub fn record(
        &self,
        grantor: &[u8],
        grantee: &[u8],
        since: u64,
        until: u64,
        evidence: &[u8],
    ) -> Result<Change, Refusal> {
        let id = self.domain.id(grantor);
        let digest = self.domain.grant(&id, grantee, since, until, self.memory.epoch(&id));
        if self.memory.status(&digest) == Status::Revoked {
            return Err(Refusal::Revoked);
        }
        self.verify_direct(grantor, &digest, evidence)?;
        Ok(Change::Status { digest, status: Status::Recorded })
    }

    /// End a grant or a stream for good. `kind` and `content` are those of the statement that `author` signed, and
    /// `evidence` is its proof for the statement [`Kind::Revoke`] with the digest of that statement as its content.
    pub fn revoke(&self, author: &[u8], kind: Kind, content: &[u8], evidence: &[u8]) -> Result<Change, Refusal> {
        if !content.starts_with(&self.domain.id(author)) {
            return Err(Refusal::OtherAuthor);
        }
        let digest = self.domain.statement(kind, content).digest;
        self.verify_direct(author, &self.domain.statement(Kind::Revoke, &digest).digest, evidence)?;
        Ok(Change::Status { digest, status: Status::Revoked })
    }

    /// End every grant and every stream that `author` signed so far. `evidence` is its proof for the statement
    /// [`Kind::RevokeAll`] with the content from [`Domain::revoke_all_content`].
    pub fn revoke_all(&self, author: &[u8], evidence: &[u8]) -> Result<Change, Refusal> {
        let authority = self.domain.id(author);
        let epoch = self.memory.epoch(&authority);
        let request = self.domain.revoke_all_content(author, epoch);
        self.verify_direct(author, &self.domain.statement(Kind::RevokeAll, &request).digest, evidence)?;
        Ok(Change::Epoch { authority, epoch: epoch.checked_add(1).ok_or(Refusal::TooLong)? })
    }
}

/// Remembers grants and revocations, in memory.
#[derive(Clone, Default)]
pub struct Registry {
    epochs: BTreeMap<Digest, u64>,
    statuses: BTreeMap<Digest, Status>,
    known: BTreeMap<Digest, Vec<u8>>,
    version: u64,
}

impl Registry {
    /// Nothing is recorded and nothing is revoked.
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember something. A revocation is never undone, and an epoch never goes back, so it does not matter if changes
    /// arrive twice or in another order.
    pub fn apply(&mut self, domain: &Domain, change: &Change) {
        match change {
            Change::Epoch { authority, epoch } => {
                let e = self.epochs.entry(*authority).or_default();
                *e = (*e).max(*epoch);
            }
            Change::Status { digest, status } => {
                let s = self.statuses.entry(*digest).or_default();
                if *s != Status::Revoked {
                    *s = *status;
                }
            }
            Change::Known { authority } => {
                self.known.insert(domain.id(authority), authority.clone());
                return;
            }
        }
        self.version += 1;
    }
}

impl Memory for Registry {
    fn epoch(&self, authority: &[u8]) -> u64 {
        Digest::new(authority).ok().and_then(|a| self.epochs.get(&a).copied()).unwrap_or(0)
    }
    fn status(&self, digest: &[u8]) -> Status {
        Digest::new(digest).ok().and_then(|d| self.statuses.get(&d).copied()).unwrap_or_default()
    }
    fn known(&self, id: &[u8]) -> Option<Vec<u8>> {
        Digest::new(id).ok().and_then(|i| self.known.get(&i).cloned())
    }
    fn version(&self) -> Option<u64> {
        Some(self.version)
    }
}
