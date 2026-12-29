use alloc::{boxed::Box, sync::Arc, vec::Vec};

use crate::{Digest, Hash, Hashing, Id, Modules, Refusal, bytes::put_sized};

const MARK: &[u8] = b"Hapteron/1";

/// What a statement is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// An authority lets another one sign for it.
    Grant = 1,
    /// A grant or a stream is over.
    Revoke = 2,
    /// Everything signed in this epoch is over.
    RevokeAll = 3,
    /// A message of the application.
    Message = 4,
    /// A reader invites a source.
    Invite = 5,
    /// A source opens a stream.
    Open = 6,
    /// A source confirms the messages of a stream so far.
    Checkpoint = 7,
    /// Every statement in a list. This is how one signature serves many statements.
    List = 8,
}

impl Kind {
    /// From its number.
    pub fn new(n: u8) -> Option<Kind> {
        use Kind::*;
        [Grant, Revoke, RevokeAll, Message, Invite, Open, Checkpoint, List].into_iter().find(|k| *k as u8 == n)
    }
}

/// Something to be signed: its kind, its content, and the digest that the signature covers.
#[derive(Clone, Copy, Debug)]
pub struct Statement<'a> {
    /// What it is about.
    pub kind: Kind,
    /// What it says.
    pub content: &'a [u8],
    /// What is signed.
    pub digest: Digest,
}

/// One place where statements count: a system, an organisation, a network.
///
/// Its name is part of everything that is signed there, so nothing that was signed in one domain counts in another.
#[derive(Clone)]
pub struct Domain {
    hash: Arc<dyn Hash>,
    prefix: Vec<u8>,
}

impl Modules {
    /// A domain with one of these hash functions, usually SHA-256, and this name.
    pub fn domain(&self, hash: Id<'_>, name: &[u8]) -> Result<Domain, Refusal> {
        Domain::new(self.hash(hash)?.clone(), name)
    }
}

impl Domain {
    /// A domain with this hash function and this name.
    pub fn new(hash: Arc<dyn Hash>, name: &[u8]) -> Result<Self, Refusal> {
        if !(1..=64).contains(&hash.width()) {
            return Err(Refusal::TooLong);
        }
        let mut prefix = MARK.to_vec();
        put_sized(&mut prefix, name)?;
        Ok(Domain { hash, prefix })
    }

    /// The name.
    pub fn name(&self) -> &[u8] {
        &self.prefix[MARK.len() + 3..]
    }

    /// How long digests are.
    pub fn width(&self) -> usize {
        self.hash.width()
    }

    /// How the content of every statement begins, or of every statement of one kind. For [`BeginsWith`](crate::BeginsWith).
    pub fn beginning(&self, kind: Option<Kind>) -> Vec<u8> {
        let mut b = self.prefix.clone();
        b.extend(kind.map(|k| k as u8));
        b
    }

    pub(crate) fn hash(&self) -> &dyn Hash {
        &*self.hash
    }

    pub(crate) fn run(&self, parts: &[&[u8]]) -> Digest {
        run(&*self.hash, parts)
    }

    /// An authority by its hash. This is what to store and to compare.
    pub fn id(&self, authority: &[u8]) -> Digest {
        self.run(&[&[0], authority])
    }

    pub(crate) fn digest(&self, kind: Kind, parts: [&[u8]; 6]) -> Digest {
        let [a, b, c, d, e, f] = parts;
        self.run(&[&self.prefix, &[kind as u8], a, b, c, d, e, f])
    }

    /// The statement with this content.
    pub fn statement<'a>(&self, kind: Kind, content: &'a [u8]) -> Statement<'a> {
        Statement { kind, content, digest: self.digest(kind, [content, &[], &[], &[], &[], &[]]) }
    }

    /// The digest of a statement whose content arrives in pieces, for example from a large file.
    pub fn digester(&self, kind: Kind) -> Digester {
        let mut hash = self.hash.start();
        hash.add(&self.prefix);
        hash.add(&[kind as u8]);
        Digester { hash, width: self.width() }
    }

    pub(crate) fn grant(&self, grantor: &[u8], grantee: &[u8], since: u64, until: u64, epoch: u64) -> Digest {
        let (s, u, e) = (since.to_be_bytes(), until.to_be_bytes(), epoch.to_be_bytes());
        self.digest(Kind::Grant, [grantor, grantee, &s, &u, &e, &[]])
    }

    pub(crate) fn leaf(&self, position: u64, salt: &[u8], message: &[u8]) -> Digest {
        self.run(&[&[0], &position.to_be_bytes(), &[salt.len() as u8], salt, message])
    }
}

/// A digest that is not finished. See [`Domain::digester`].
pub struct Digester {
    hash: Box<dyn Hashing>,
    width: usize,
}

impl Digester {
    /// The next piece of the content.
    pub fn add(&mut self, piece: &[u8]) {
        self.hash.add(piece);
    }

    /// The digest of the statement.
    pub fn finish(self) -> Digest {
        Digest::fill(self.width, |out| self.hash.finish(out))
    }
}

pub(crate) fn run(hash: &dyn Hash, parts: &[&[u8]]) -> Digest {
    Digest::fill(hash.width(), |out| hash.run(parts, out))
}
