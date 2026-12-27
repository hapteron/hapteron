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
    /// How often this authority has ended everything it had signed.
    fn epoch(&self, authority: &[u8]) -> u64;
    /// What is known about the grant or stream with this digest.
    fn status(&self, digest: &[u8]) -> Status;
    /// The bytes of the authority with this hash, if they are at hand. They count only through their hash.
    fn known(&self, id: &[u8]) -> Option<Vec<u8>>;
    /// A number that is different whenever an epoch or a status is. A reader then need not ask again for every message. It
    /// has to be given the same memory every time.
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

impl World<'_> {
    /// Did `authority` authorise the statement with this digest, itself or through others that it gave its word to?
    pub fn verify(&self, authority: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), Refusal> {
        self.says(authority, digest, proof, false, DEPTH)
    }

    /// Did `authority` itself authorise the statement? For what must not be delegated.
    pub fn verify_direct(&self, authority: &[u8], digest: &[u8], proof: &[u8]) -> Result<(), Refusal> {
        self.says(authority, digest, proof, true, DEPTH)
    }

    fn says(&self, a: &[u8], m: &[u8], proof: &[u8], direct: bool, depth: u32) -> Result<(), Refusal> {
        if depth == 0 {
            return Err(Refusal::TooDeep);
        }
        let mut p = Cut::new(proof);
        match p.number(1)? {
            0 => self.itself(a, m, p, direct, depth),
            1 | 2 if direct => Err(Refusal::NotDirect),
            kind @ (1 | 2) => self.by_grant(a, m, p, kind == 1, depth),
            3 => {
                let hash = self.domain.hash();
                let root = Way::read(&mut p, hash)?.climb(hash, run(hash, &[&[0], m]));
                let list = self.domain.statement(Kind::List, &root).digest;
                self.says(a, &list, p.rest(), direct, depth - 1)
            }
            _ => Err(Refusal::Malformed),
        }
    }

    fn by_grant(&self, a: &[u8], m: &[u8], mut p: Cut<'_>, evidence: bool, depth: u32) -> Result<(), Refusal> {
        let (since, until) = (p.number(8)?, p.number(8)?);
        let grantee = &*self.shown(&mut p)?;
        if self.now < since || until < self.now {
            return Err(Refusal::NotNow);
        }
        let id = self.domain.id(a);
        let grant = self.domain.grant(&id, &self.domain.id(grantee), since, until, self.memory.epoch(&id));
        match (self.memory.status(&grant), evidence) {
            (Status::Revoked, _) => return Err(Refusal::Revoked),
            (_, true) => self.says(a, &grant, p.sized()?, true, depth - 1)?,
            (Status::Recorded, false) => {}
            (Status::Unknown, false) => return Err(Refusal::NotRecorded),
        }
        self.says(grantee, m, p.rest(), false, depth - 1)
    }

    fn itself(&self, authority: &[u8], m: &[u8], mut p: Cut<'_>, direct: bool, depth: u32) -> Result<(), Refusal> {
        let mut a = Cut::new(authority);
        match a.number(1)? {
            1 => {
                let module = self.modules.key(Id::read(&mut a)?)?;
                if module.check(a.rest(), m, p.rest()) { Ok(()) } else { Err(Refusal::BadSignature) }
            }
            2 => {
                let module = self.modules.limit(Id::read(&mut a)?)?;
                let (params, witness) = (a.sized()?, p.sized()?);
                let at = Moment { now: self.now, modules: self.modules };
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
                let hash = &**self.modules.hash(Id::read(&mut a)?)?;
                let way = Way::read(&mut p, hash)?;
                let leaf = &*self.shown(&mut p)?;
                if *way.climb(hash, run(hash, &[&[0], leaf])) != *a.rest() {
                    return Err(Refusal::NotInList);
                }
                self.says(leaf, m, p.rest(), direct, depth - 1)
            }
            _ => Err(Refusal::Malformed),
        }
    }

    /// An authority inside a proof, in full or by its hash.
    fn shown<'p>(&self, p: &mut Cut<'p>) -> Result<Cow<'p, [u8]>, Refusal> {
        let inline = p.sized()?;
        if !inline.is_empty() {
            return Ok(Cow::Borrowed(inline));
        }
        let id = p.take(self.domain.width())?;
        self.memory.known(id).map(Cow::Owned).ok_or(Refusal::UnknownAuthority)
    }

    /// Whether a stream still counts.
    pub(crate) fn in_force(&self, o: &Opening<'_>, stream: &Digest) -> Result<(), Refusal> {
        if self.now < o.since || o.until < self.now {
            return Err(Refusal::NotNow);
        }
        if self.memory.status(stream) == Status::Revoked {
            return Err(Refusal::Revoked);
        }
        if self.memory.epoch(o.author) == o.epoch { Ok(()) } else { Err(Refusal::OldEpoch) }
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
