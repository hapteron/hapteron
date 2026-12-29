use alloc::{sync::Arc, vec::Vec};

use crate::{
    Agreement, Cut, Digest, Domain, Id, Kind, Refusal, Seal, Secret, Signer, Statement, World,
    bytes::put_sized,
    frame::{self, HEAD, Type},
    module::Shared,
};

struct Offer {
    /// The names of the seal and of the agreement, as they stand in the invitation.
    names: Vec<u8>,
    seal: Arc<dyn Seal>,
    agreement: Arc<dyn Agreement>,
    private: Secret,
}

/// A reader asks a source to open a stream. This is what the reader keeps until the stream is open.
///
/// The random number in it makes sure that the stream is a new one. The offers lead to a key that only the two share. An
/// invitation is for one stream.
pub struct Invitation {
    content: Vec<u8>,
    frame: Vec<u8>,
    digest: Digest,
    offers: Vec<Offer>,
}

impl Invitation {
    /// Each offer names a seal and an agreement, the best one first. Without offers there will be no key.
    ///
    /// `me` proves who the reader is. A source refuses to encrypt for somebody that it does not know. `nonce` has to be
    /// random. Let the invitation count for some minutes more than it needs, because the clock of the source may be
    /// ahead.
    pub fn new(
        world: &World<'_>,
        me: Option<&dyn Signer>,
        until: u64,
        nonce: [u8; 32],
        offers: &[(Id<'_>, Id<'_>)],
    ) -> Result<Self, Refusal> {
        let i = Self::unsigned(world, me.map_or(&[], |s| s.authority()), until, nonce, offers)?;
        let proof = me.map(|me| me.prove(&i.statement())).transpose()?;
        i.signed(proof.as_deref().unwrap_or_default())
    }

    /// The same for a reader whose key is somewhere else. `me` is its authority, or empty. Then the
    /// [`statement`](Invitation::statement) has to be signed, and the proof is added with [`signed`](Invitation::signed).
    pub fn unsigned(
        world: &World<'_>,
        me: &[u8],
        until: u64,
        nonce: [u8; 32],
        offers: &[(Id<'_>, Id<'_>)],
    ) -> Result<Self, Refusal> {
        if until < world.now {
            return Err(Refusal::NotNow); // it would never count
        }
        let modules = world.modules;
        let mut content = nonce.to_vec();
        content.extend_from_slice(&until.to_be_bytes());
        put_sized(&mut content, me)?;
        content.push(u8::try_from(offers.len()).map_err(|_| Refusal::TooLong)?);
        let mut kept = Vec::with_capacity(offers.len());
        for (seal, agreement) in offers {
            let mut names = Vec::new();
            seal.write(&mut names)?;
            agreement.write(&mut names)?;
            let (seal, agreement) = (modules.seal(*seal)?.clone(), modules.agreement(*agreement)?.clone());
            let (private, share) = agreement.invite().ok_or(Refusal::NoKey)?;
            content.extend_from_slice(&names);
            put_sized(&mut content, &share)?;
            kept.push(Offer { names, seal, agreement, private });
        }
        let digest = world.domain.statement(Kind::Invite, &content).digest;
        Ok(Invitation { content, digest, frame: Vec::new(), offers: kept })
    }

    /// What the reader has to sign.
    pub fn statement(&self) -> Statement<'_> {
        Statement { kind: Kind::Invite, content: &self.content, digest: self.digest }
    }

    /// Add the proof, or an empty one if the reader does not say who it is. Now there is a [`frame`](Invitation::frame).
    pub fn signed(mut self, proof: &[u8]) -> Result<Self, Refusal> {
        let mut f = alloc::vec![0; HEAD];
        put_sized(&mut f, &self.content)?;
        f.extend_from_slice(proof);
        self.frame = frame::finish(f, Type::Invite, 0)?;
        Ok(self)
    }

    /// What to send to the source.
    pub fn frame(&self) -> &[u8] {
        &self.frame
    }

    /// What the stream has to refer to.
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// The key that follows from the answer of the source.
    pub(crate) fn finish(&self, sealing: &[u8]) -> Result<Option<Shared>, Refusal> {
        if self.offers.is_empty() && sealing.is_empty() {
            return Ok(None);
        }
        let offer = self.offers.iter().find(|o| sealing.starts_with(&o.names)).ok_or(Refusal::NoKey)?;
        let secret = offer.agreement.finish(&offer.private, &sealing[offer.names.len()..]).ok_or(Refusal::NoKey)?;
        Ok(Some((offer.seal.clone(), secret)))
    }
}

/// An invitation that arrived at a source. Nothing about it has been checked yet.
pub struct Asked<'a> {
    /// Who asks, if it says so. Look here first whether this reader is welcome: accepting costs a public-key operation.
    pub reader: Option<&'a [u8]>,
    /// The last second in which the invitation counts.
    pub until: u64,
    offers: Cut<'a>,
    count: u64,
    proof: &'a [u8],
    digest: Digest,
}

impl<'a> Asked<'a> {
    /// Read the frame.
    pub fn read(domain: &Domain, frame: &'a [u8]) -> Result<Self, Refusal> {
        let (flags, mut b) = frame::body(frame, Type::Invite)?;
        let content = b.sized()?;
        let proof = b.rest();
        let mut c = Cut::new(content);
        c.take(32)?;
        let until = c.number(8)?;
        let reader = Some(c.sized()?).filter(|r| !r.is_empty());
        if flags != 0 || (reader.is_none() && !proof.is_empty()) {
            return Err(Refusal::Malformed);
        }
        let count = c.number(1)?;
        Ok(Asked { reader, until, count, offers: c, proof, digest: domain.statement(Kind::Invite, content).digest })
    }

    /// Check that the invitation is genuine, and agree on a key with the first offer that the modules allow.
    pub fn accept(&self, world: &World<'_>) -> Result<Answer, Refusal> {
        if self.until < world.now {
            return Err(Refusal::NotNow);
        }
        if let Some(reader) = self.reader {
            world.verify(reader, &self.digest, self.proof)?;
        }
        let mut c = self.offers;
        let mut chosen = None;
        for _ in 0..self.count {
            let (seal, agreement, share) = (Id::read(&mut c)?, Id::read(&mut c)?, c.sized()?);
            if let (None, Ok(s), Ok(a)) = (&chosen, world.modules.seal(seal), world.modules.agreement(agreement)) {
                chosen = Some((seal, agreement, share, s, a));
            }
        }
        c.end()?;
        let mut sealing = Vec::new();
        let keys = match chosen {
            None if self.count == 0 => None,
            None => return Err(Refusal::UnknownModule),
            Some((seal, agreement, share, s, a)) => {
                if s.conceals() && self.reader.is_none() {
                    return Err(Refusal::Anonymous);
                }
                let (secret, reply) = a.accept(share).ok_or(Refusal::NoKey)?;
                seal.write(&mut sealing)?;
                agreement.write(&mut sealing)?;
                sealing.extend_from_slice(&reply);
                Some((s.clone(), secret))
            }
        };
        Ok(Answer { invitation: self.digest, reader: self.reader.map(|r| world.domain.id(r)), sealing, keys })
    }
}

/// An invitation that was accepted. It goes into the opening of one stream.
pub struct Answer {
    pub(crate) invitation: Digest,
    pub(crate) reader: Option<Digest>,
    pub(crate) sealing: Vec<u8>,
    pub(crate) keys: Option<Shared>,
}
