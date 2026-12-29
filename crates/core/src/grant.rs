use alloc::vec::Vec;

use crate::{
    Change, Cut, Domain, Header, Kind, Refusal, Signer, Status, World,
    bytes::put_sized,
    frame::{self, HEAD, Type},
};

/// One authority lets another one sign for it.
///
/// The grantee needs this for its proofs: see [`Delegate`](crate::Delegate). [`frame`](Grant::frame) makes one byte
/// string of it, to be stored or sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The authority that signed the grant.
    pub grantor: Vec<u8>,
    /// The authority that may sign for the grantor.
    pub grantee: Vec<u8>,
    /// The first second in which the grant counts. Let it be some minutes ago, because clocks differ.
    pub since: u64,
    /// The last one.
    pub until: u64,
    /// The epoch of the grantor.
    pub epoch: u64,
    /// The proof of the grantor for the [`content`](Grant::content).
    pub evidence: Vec<u8>,
}

impl Grant {
    /// Let the grantor sign. Its epoch comes from the memory of the world, so its own revocations have to be there.
    pub fn new(
        world: &World<'_>,
        grantor: &dyn Signer,
        grantee: &[u8],
        since: u64,
        until: u64,
    ) -> Result<Self, Refusal> {
        let mut grant = Self::unsigned(world, grantor.authority(), grantee, since, until)?;
        grant.evidence = grantor.prove(&world.domain.statement(Kind::Grant, &grant.content(world.domain)))?;
        Ok(grant)
    }

    /// The same for a grantor whose key is somewhere else. Add its proof as the [`evidence`](Grant::evidence).
    pub fn unsigned(
        world: &World<'_>,
        grantor: &[u8],
        grantee: &[u8],
        since: u64,
        until: u64,
    ) -> Result<Self, Refusal> {
        if until < world.now.max(since) {
            return Err(Refusal::NotNow); // it would never count
        }
        let epoch = world.memory.epoch(&world.domain.id(grantor));
        Ok(Grant { grantor: grantor.to_vec(), grantee: grantee.to_vec(), since, until, epoch, evidence: Vec::new() })
    }

    /// The content of the statement that the grantor signs.
    pub fn content(&self, domain: &Domain) -> Vec<u8> {
        let mut c = domain.id(&self.grantor).to_vec();
        c.extend_from_slice(&domain.id(&self.grantee));
        c.extend([self.since, self.until, self.epoch].iter().flat_map(|n| n.to_be_bytes()));
        c
    }

    /// As one byte string.
    pub fn frame(&self) -> Result<Vec<u8>, Refusal> {
        let mut f = alloc::vec![0; HEAD];
        put_sized(&mut f, &self.grantor)?;
        put_sized(&mut f, &self.grantee)?;
        f.extend([self.since, self.until, self.epoch].iter().flat_map(|n| n.to_be_bytes()));
        f.extend_from_slice(&self.evidence);
        frame::finish(f, Type::Grant, 0)
    }

    /// From a byte string. This checks nothing yet: see [`World::check_grant`] and [`World::record`].
    pub fn read(frame: &[u8]) -> Result<Self, Refusal> {
        let (flags, mut b) = frame::body(frame, Type::Grant)?;
        if flags != 0 {
            return Err(Refusal::Malformed);
        }
        Ok(Grant {
            grantor: b.sized()?.to_vec(),
            grantee: b.sized()?.to_vec(),
            since: b.number(8)?,
            until: b.number(8)?,
            epoch: b.number(8)?,
            evidence: b.rest().to_vec(),
        })
    }
}

/// An authority ends something that it signed: a grant, a stream, or all of them.
///
/// Only the authority itself can do that, not one that may sign for it. It counts wherever it was
/// [checked](World::revoke) and remembered, and nowhere else, so every verifier needs it. It does no harm if it arrives
/// twice or late.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    /// Who signed what ends now.
    pub author: Vec<u8>,
    /// What it is: a [`Kind::Grant`], the [`Kind::Open`] of a stream, or [`Kind::RevokeAll`].
    pub kind: Kind,
    /// The content of the statement that ends. For [`Kind::RevokeAll`], the author and the epoch that ends.
    pub content: Vec<u8>,
    /// The proof of the author for the [`statement`](Revocation::request).
    pub evidence: Vec<u8>,
}

impl Revocation {
    /// Let the author end one thing. `frame` is the grant, or the first frame of the stream.
    pub fn new(domain: &Domain, author: &dyn Signer, frame: &[u8]) -> Result<Self, Refusal> {
        Self::unsigned(domain, author.authority(), frame)?.sign(domain, author)
    }

    /// Let the author end every grant and every stream that it signed so far. Its epoch comes from the memory of the
    /// world.
    ///
    /// Single messages that the author signed go on to count: whoever does not want that has to stop trusting the
    /// author. This is also the only remedy if somebody else has used the key of the author itself: they may have signed
    /// grants for later epochs as well.
    pub fn all(world: &World<'_>, author: &dyn Signer) -> Result<Self, Refusal> {
        Self::unsigned_all(world, author.authority()).sign(world.domain, author)
    }

    /// The same as [`new`](Revocation::new) for an author whose key is somewhere else. Add its proof for the
    /// [`request`](Revocation::request) as the [`evidence`](Revocation::evidence).
    pub fn unsigned(domain: &Domain, author: &[u8], frame: &[u8]) -> Result<Self, Refusal> {
        let (kind, content) = match Header::read(frame)?.ok_or(Refusal::Malformed)?.kind {
            Type::Grant => (Kind::Grant, Grant::read(frame)?.content(domain)),
            Type::Open => (Kind::Open, frame::body(frame, Type::Open)?.1.sized()?.to_vec()),
            _ => return Err(Refusal::Malformed),
        };
        if !content.starts_with(&domain.id(author)) {
            return Err(Refusal::OtherAuthor);
        }
        Ok(Revocation { author: author.to_vec(), kind, content, evidence: Vec::new() })
    }

    /// The same as [`all`](Revocation::all) for an author whose key is somewhere else.
    pub fn unsigned_all(world: &World<'_>, author: &[u8]) -> Self {
        let id = world.domain.id(author);
        let content = [&id[..], &world.memory.epoch(&id).to_be_bytes()].concat();
        Revocation { author: author.to_vec(), kind: Kind::RevokeAll, content, evidence: Vec::new() }
    }

    fn sign(mut self, domain: &Domain, author: &dyn Signer) -> Result<Self, Refusal> {
        let (kind, content) = self.request(domain);
        self.evidence = author.prove(&domain.statement(kind, &content))?;
        Ok(self)
    }

    /// The kind and the content of the statement that the author signs to end the other one.
    pub fn request(&self, domain: &Domain) -> (Kind, Vec<u8>) {
        match self.kind {
            Kind::RevokeAll => (Kind::RevokeAll, self.content.clone()),
            kind => (Kind::Revoke, domain.statement(kind, &self.content).digest.to_vec()),
        }
    }

    /// As one byte string.
    pub fn frame(&self) -> Result<Vec<u8>, Refusal> {
        let mut f = alloc::vec![0; HEAD];
        put_sized(&mut f, &self.author)?;
        f.push(self.kind as u8);
        put_sized(&mut f, &self.content)?;
        f.extend_from_slice(&self.evidence);
        frame::finish(f, Type::Revocation, 0)
    }

    /// From a byte string. This checks nothing yet: see [`World::revoke`].
    pub fn read(frame: &[u8]) -> Result<Self, Refusal> {
        let (flags, mut b) = frame::body(frame, Type::Revocation)?;
        let author = b.sized()?.to_vec();
        let kind = Kind::new(b.number(1)? as u8).ok_or(Refusal::Malformed)?;
        if flags != 0 {
            return Err(Refusal::Malformed);
        }
        Ok(Revocation { author, kind, content: b.sized()?.to_vec(), evidence: b.rest().to_vec() })
    }
}

/// These functions check grants and revocations, and say what has to be remembered. They change nothing themselves.
impl World<'_> {
    /// Whether a grant counts at this moment.
    pub fn check_grant(&self, grant: &Grant) -> Result<(), Refusal> {
        if self.now < grant.since {
            return Err(Refusal::NotNow);
        }
        self.record(grant).map(drop)
    }

    /// A grant that does not end before this moment. Once this is remembered, proofs need not show the evidence any
    /// more, and may name the grantee by its hash.
    pub fn record(&self, grant: &Grant) -> Result<Change, Refusal> {
        if grant.until < self.now {
            return Err(Refusal::NotNow);
        }
        self.in_epoch(&self.domain.id(&grant.grantor), grant.epoch)?;
        let digest = self.domain.statement(Kind::Grant, &grant.content(self.domain)).digest;
        if self.memory.status(&digest) == Status::Revoked {
            return Err(Refusal::Revoked);
        }
        self.verify_direct(&grant.grantor, &digest, &grant.evidence)?;
        Ok(Change::Recorded { digest, until: grant.until, grantee: grant.grantee.clone() })
    }

    /// Something has ended for good.
    ///
    /// A request to end everything names an epoch, and ends that one and all before it. So a verifier that missed an
    /// earlier one needs only the newest. It is refused if it names an epoch that is 2^32 or more above the present one.
    pub fn revoke(&self, r: &Revocation) -> Result<Change, Refusal> {
        let id = self.domain.id(&r.author);
        let Some(rest) = r.content.strip_prefix(&id[..]) else { return Err(Refusal::OtherAuthor) };
        let change = if r.kind == Kind::RevokeAll {
            let mut rest = Cut::new(rest);
            let epoch = rest.number(8)?;
            rest.end()?;
            // One request must not use up all epochs that are left. No honest author gets this far ahead of a verifier.
            let near = epoch.saturating_sub(self.memory.epoch(&id)) < 1 << 32;
            let next = epoch.checked_add(1).filter(|_| near).ok_or(Refusal::Malformed)?;
            Change::Epoch { authority: id, epoch: next }
        } else {
            Change::Revoked { digest: self.domain.statement(r.kind, &r.content).digest }
        };
        let (kind, content) = r.request(self.domain);
        self.verify_direct(&r.author, &self.domain.statement(kind, &content).digest, &r.evidence)?;
        Ok(change)
    }

    /// Whether this is the present epoch of the authority with this hash.
    pub(crate) fn in_epoch(&self, authority: &[u8], epoch: u64) -> Result<(), Refusal> {
        match self.memory.epoch(authority).cmp(&epoch) {
            core::cmp::Ordering::Equal => Ok(()),
            core::cmp::Ordering::Greater => Err(Refusal::OldEpoch),
            core::cmp::Ordering::Less => Err(Refusal::NewEpoch),
        }
    }
}
