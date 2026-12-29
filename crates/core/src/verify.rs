use alloc::{borrow::Cow, vec::Vec};

use crate::{Cut, Digest, Domain, Hash, Id, Kind, Modules, Moment, Opening, Refusal, domain::run, tree::node};

const DEPTH: u32 = 16;

/// What is remembered about a grant or a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Status {
    /// Nothing.
    #[default]
    Unknown,
    /// Its evidence was checked.
    Recorded,
    /// It is over, for good.
    Revoked,
}

/// What a verifier remembers. Where it is kept is not decided here: see [`Registry`](crate::Registry) for one in memory.
pub trait Memory: Sync {
    /// How often this authority has ended all its grants and streams.
    fn epoch(&self, authority: &[u8]) -> u64;
    /// What is known about the grant or stream with this digest.
    fn status(&self, digest: &[u8]) -> Status;
    /// The bytes of the authority with this hash, if they are at hand. They count only through their hash.
    fn known(&self, id: &[u8]) -> Option<Vec<u8>>;
    /// A number that is different whenever something was revoked or an epoch has changed. A reader then need not ask
    /// again for every message. It has to be given the same memory every time.
    fn version(&self) -> Option<u64> {
        None
    }
}

/// Remembers nothing.
pub struct Nothing;

impl Memory for Nothing {
    fn epoch(&self, _: &[u8]) -> u64 {
        0
    }
    fn status(&self, _: &[u8]) -> Status {
        Status::Unknown
    }
    fn known(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
    fn version(&self) -> Option<u64> {
        Some(0)
    }
}

/// Everything that a verifier relies on.
#[derive(Clone, Copy)]
pub struct World<'a> {
    /// The algorithms.
    pub modules: &'a Modules,
    /// Where the statements count.
    pub domain: &'a Domain,
    /// Unix time in seconds.
    pub now: u64,
    /// What was recorded and revoked.
    pub memory: &'a dyn Memory,
}

/// Who signed, and until when that counts.
#[derive(Clone, Debug)]
pub struct Signers {
    /// The authorities of the keys that signed, in the order of the proof. With a grant, these are the keys of the
    /// grantee.
    pub keys: Vec<Vec<u8>>,
    /// The last second in which all grants of the proof count. Without grants this is the largest number.
    pub until: u64,
    /// What every signature in the proof covers, also those of the grants.
    digests: Vec<Vec<u8>>,
}

impl World<'_> {
    /// Did `authority` authorise the statement with this digest, itself or through others that may sign for it?
    pub fn verify(&self, authority: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), Refusal> {
        self.signers(authority, digest, proof).map(drop)
    }

    /// The same question, and who signed.
    pub fn signers(&self, authority: &[u8], digest: &[u8], proof: &[u8]) -> Result<Signers, Refusal> {
        let mut pass = Pass::new(self, None);
        pass.says(authority, digest, proof, false, DEPTH)?;
        Ok(pass.found)
    }

    /// Did `authority` itself authorise the statement? For what must not be delegated.
    pub fn verify_direct(&self, authority: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), Refusal> {
        Pass::new(self, None).says(authority, digest, proof, true, DEPTH)
    }

    /// Whether a proof still counts that was accepted before. This is cheap, because it checks no signature.
    pub(crate) fn still(&self, a: &[u8], digest: &[u8], proof: &[u8], before: &Signers) -> Result<(), Refusal> {
        Pass::new(self, Some(before)).says(a, digest, proof, false, DEPTH)
    }

    /// The authority with this hash, if the memory has it.
    fn known(&self, id: &Digest) -> Result<Vec<u8>, Refusal> {
        self.memory.known(id).filter(|a| self.domain.id(a) == *id).ok_or(Refusal::UnknownAuthority)
    }

    /// Whether a stream still counts, apart from the proof of its opening.
    pub(crate) fn in_force(&self, o: &Opening<'_>, stream: &Digest) -> Result<(), Refusal> {
        if self.now < o.since || o.until < self.now {
            return Err(Refusal::NotNow);
        }
        if self.memory.status(stream) == Status::Revoked {
            return Err(Refusal::Revoked);
        }
        self.in_epoch(o.author, o.epoch)
    }
}

/// One way through a proof.
struct Pass<'w> {
    world: &'w World<'w>,
    /// The same proof was accepted before, and this is what was found then.
    before: Option<&'w Signers>,
    /// How many signatures were compared with `before`.
    compared: usize,
    found: Signers,
}

impl<'w> Pass<'w> {
    fn new(world: &'w World<'w>, before: Option<&'w Signers>) -> Self {
        let found = Signers { keys: Vec::new(), until: u64::MAX, digests: Vec::new() };
        Pass { world, before, compared: 0, found }
    }

    fn says(&mut self, a: &[u8], m: &[u8], proof: &[u8], direct: bool, depth: u32) -> Result<(), Refusal> {
        if depth == 0 {
            return Err(Refusal::TooDeep);
        }
        let mut p = Cut::new(proof);
        match p.number(1)? {
            0 => self.itself(a, m, p, direct, depth),
            1 | 2 if direct => Err(Refusal::NotDirect),
            kind @ (1 | 2) => self.by_grant(a, m, p, kind == 1, depth),
            3 => {
                let domain = self.world.domain;
                let hash = domain.hash();
                let root = Way::read(&mut p, hash)?.climb(hash, run(hash, &[&[0], m]));
                let list = domain.statement(Kind::List, &root).digest;
                self.says(a, &list, p.rest(), direct, depth - 1)
            }
            _ => Err(Refusal::Malformed),
        }
    }

    fn by_grant(&mut self, a: &[u8], m: &[u8], mut p: Cut<'_>, shows: bool, depth: u32) -> Result<(), Refusal> {
        let w = self.world;
        let (since, until, grantee) = (p.number(8)?, p.number(8)?, p.sized()?);
        // In full, or only the hash.
        let named = if grantee.is_empty() { Digest::new(p.take(w.domain.width())?)? } else { w.domain.id(grantee) };
        if w.now < since || until < w.now {
            return Err(Refusal::NotNow);
        }
        let evidence = if shows { Some(p.sized()?) } else { None };
        let grantor = w.domain.id(a);
        let (epoch, keys) = (w.memory.epoch(&grantor), self.found.keys.len());
        let mut given = |epoch| {
            let grant = w.domain.grant(&grantor, &named, since, until, epoch);
            self.given(a, &grant, evidence, depth - 1)
        };
        if let Err(e) = given(epoch) {
            // A grant of another epoch looks like a wrong signature. If it is from the one before, from the first one
            // or from the next one, say so.
            let mut is_from = |other: Option<u64>| other.is_some_and(|o| given(o).is_ok());
            return Err(match e {
                Refusal::BadSignature | Refusal::NotRecorded
                    if is_from(epoch.checked_sub(1)) || (epoch > 1 && is_from(Some(0))) =>
                {
                    Refusal::OldEpoch
                }
                Refusal::BadSignature if is_from(epoch.checked_add(1)) => Refusal::NewEpoch,
                e => e,
            });
        }
        self.found.keys.truncate(keys); // without those of the grantor
        self.found.until = self.found.until.min(until);
        let grantee = if grantee.is_empty() { Cow::Owned(w.known(&named)?) } else { Cow::Borrowed(grantee) };
        self.says(&grantee, m, p.rest(), false, depth - 1)
    }

    /// Whether this grant was given: here is its evidence, or it was recorded.
    fn given(&mut self, a: &[u8], grant: &Digest, evidence: Option<&[u8]>, depth: u32) -> Result<(), Refusal> {
        match (self.world.memory.status(grant), evidence) {
            (Status::Revoked, _) => Err(Refusal::Revoked),
            (_, Some(evidence)) => self.says(a, grant, evidence, true, depth),
            (Status::Recorded, None) => Ok(()),
            (Status::Unknown, None) => Err(Refusal::NotRecorded),
        }
    }

    fn itself(&mut self, authority: &[u8], m: &[u8], mut p: Cut<'_>, direct: bool, depth: u32) -> Result<(), Refusal> {
        let w = self.world;
        let mut a = Cut::new(authority);
        match a.number(1)? {
            1 => {
                let module = w.modules.key(Id::read(&mut a)?)?;
                if let Some(before) = self.before {
                    // An algorithm always gives the same answer. Only what was signed can be different now, because it
                    // depends on the epoch of a grantor.
                    let same = before.digests.get(self.compared).is_some_and(|d| *d == m);
                    self.compared += 1;
                    return if same { Ok(()) } else { Err(Refusal::OldEpoch) };
                }
                if !module.check(a.rest(), m, p.rest()) {
                    return Err(Refusal::BadSignature);
                }
                self.found.keys.push(authority.to_vec());
                self.found.digests.push(m.to_vec());
                Ok(())
            }
            2 => {
                let module = w.modules.limit(Id::read(&mut a)?)?;
                let (params, witness) = (a.sized()?, p.sized()?);
                let at = Moment { now: w.now, modules: w.modules };
                if !module.allow(&at, params, m, witness) {
                    return Err(Refusal::NotAllowed);
                }
                self.says(a.rest(), m, p.rest(), direct, depth - 1)
            }
            3 => {
                let (need, count) = (a.number(1)?, a.number(1)?);
                if need == 0 || need > count {
                    return Err(Refusal::Malformed);
                }
                let mut took = 0;
                for _ in 0..count {
                    let (member, part) = (a.sized()?, p.sized()?);
                    if !part.is_empty() {
                        self.says(member, m, part, direct, depth - 1)?;
                        took += 1;
                    }
                }
                a.end()?;
                p.end()?;
                if took >= need { Ok(()) } else { Err(Refusal::TooFew) }
            }
            4 => {
                let hash = &**w.modules.hash(Id::read(&mut a)?)?;
                let way = Way::read(&mut p, hash)?;
                let mut leaf = Cow::Borrowed(p.sized()?);
                if leaf.is_empty() {
                    leaf = Cow::Owned(w.known(&Digest::new(p.take(w.domain.width())?)?)?);
                }
                if *way.climb(hash, run(hash, &[&[0], &leaf])) != *a.rest() {
                    return Err(Refusal::NotInList);
                }
                self.says(&leaf, m, p.rest(), direct, depth - 1)
            }
            _ => Err(Refusal::Malformed),
        }
    }
}

/// The way from an entry to the root of its list, as it is written in a proof.
struct Way<'a> {
    bits: u64,
    hashes: &'a [u8],
}

impl<'a> Way<'a> {
    fn read(p: &mut Cut<'a>, hash: &dyn Hash) -> Result<Self, Refusal> {
        let (levels, bits) = (p.number(1)?, p.number(4)?);
        if levels > 32 || bits >> levels != 0 {
            return Err(Refusal::Malformed);
        }
        Ok(Way { bits, hashes: p.take(levels as usize * hash.width())? })
    }

    fn climb(&self, hash: &dyn Hash, mut at: Digest) -> Digest {
        for (i, other) in self.hashes.chunks(hash.width().max(1)).enumerate() {
            at = if self.bits >> i & 1 == 1 { node(hash, other, &at) } else { node(hash, &at, other) };
        }
        at
    }
}
