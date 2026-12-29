use alloc::{boxed::Box, sync::Arc, vec::Vec};

use crate::{
    Batch, Cut, Digest, Invitation, Kind, Opening, Order, Refusal, Signers, Statement, Tree, World,
    frame::{self, BEFORE, END, HEAD, Header, Opened, Type, WAY},
    source::{Keys, Salts, leaf},
    tree::climb,
};

/// Who a stream has to come from.
#[derive(Clone, Copy)]
pub enum Author<'a> {
    /// This authority.
    Known(&'a [u8]),
    /// The authority with this hash. The source has to introduce it, or the memory has to know it.
    Id(&'a [u8]),
}

/// What a reader expects of a stream before it accepts it.
#[derive(Clone, Copy)]
pub struct Expect<'a> {
    /// Who it comes from.
    pub author: Author<'a>,
    /// The authority of this reader, if it has one. Streams for others are refused.
    pub me: Option<&'a [u8]>,
    /// The invitation that the stream has to answer, if this reader sent one.
    pub invitation: Option<&'a Invitation>,
    /// The most messages that may wait for a checkpoint. The reader remembers one hash for each of them.
    pub window: u32,
}

impl<'a> Expect<'a> {
    /// A stream of this author, for everybody, with a window of up to 1,048,576 messages.
    ///
    /// Change what does not fit: `Expect { me: Some(me), ..Expect::of(author) }`.
    pub fn of(author: &'a [u8]) -> Self {
        Expect { author: Author::Known(author), me: None, invitation: None, window: 1 << 20 }
    }
}

/// What a frame brought.
pub enum Event<'f> {
    /// A genuine message.
    Message {
        /// Counted from 0.
        position: u64,
        /// What the source said.
        content: &'f [u8],
    },
    /// The next message of a stream without a key. Nothing proves yet that it is genuine: that takes a checkpoint, and
    /// then [`Reader::proven`] is above this position.
    Unproven {
        /// Counted from 0.
        position: u64,
        /// What the source is supposed to have said.
        content: &'f [u8],
    },
    /// A checkpoint that fits to what was read. Its signature has to be checked: see [`Reader::settle`].
    Checkpoint(Box<Claim>),
    /// The source says that nothing follows.
    End,
}

/// A checkpoint that arrived and whose signature nobody has checked yet.
pub struct Claim {
    batch: Batch,
    proof: Vec<u8>,
}

/// What a checkpoint says, without the signature.
struct Point {
    stream: Digest,
    digest: Digest,
    root: Digest,
    first: u64,
    count: usize,
    last: bool,
}

/// The result of checking some checkpoints of a stream. Only [`check`] makes it, and [`Reader::learn`] takes it.
pub struct Checked {
    valid: Vec<Point>,
    invalid: Vec<(Digest, Refusal)>,
    results: Vec<Option<bool>>,
}

impl Checked {
    /// Whether the signature of each checkpoint is right, in the order in which they were given to [`check`]. `None`: a
    /// newer one proves the same messages, so nobody has looked at this signature. See [`Claim::check`].
    pub fn results(&self) -> &[Option<bool>] {
        &self.results
    }
}

impl AsRef<Claim> for Claim {
    fn as_ref(&self) -> &Claim {
        self
    }
}

/// Check the signatures of checkpoints of one stream, oldest first. Give it all that arrived since the last time.
///
/// If all messages come in order, each checkpoint covers everything before it, so only the newest signature is checked.
/// The others are looked at only if that one is not valid.
///
/// This is the expensive part of reading. It does not need the reader, so another thread can do it.
pub fn check(world: &World<'_>, claims: &[impl AsRef<Claim>]) -> Checked {
    let mut result = Checked { valid: Vec::new(), invalid: Vec::new(), results: alloc::vec![None; claims.len()] };
    for (i, claim) in claims.iter().map(AsRef::as_ref).enumerate().rev() {
        let (b, answer) = (&claim.batch, claim.check(world));
        result.results[i] = Some(answer.is_ok());
        if let Err(e) = answer {
            result.invalid.push((b.digest, e));
            continue;
        }
        let (stream, digest, root) = (b.opened.stream, b.digest, b.root);
        result.valid.push(Point { stream, digest, root, first: b.first, count: b.count, last: b.last });
        if b.opened.opening().order == Order::Every {
            break;
        }
    }
    result
}

impl Claim {
    /// The checkpoint without its signature.
    pub fn statement(&self) -> Statement<'_> {
        self.batch.statement()
    }

    /// The position of the first message that it covers.
    pub fn first(&self) -> u64 {
        self.batch.first
    }

    /// How many messages it covers.
    pub fn count(&self) -> usize {
        self.batch.count
    }

    /// Whether it is the last one of the stream.
    pub fn last(&self) -> bool {
        self.batch.last
    }

    /// Whether its own signature is right. A stream can go on without knowing this, if a newer checkpoint proves the
    /// same messages, but [`evidence`](Claim::evidence) convinces nobody if it is not.
    pub fn check(&self, world: &World<'_>) -> Result<(), Refusal> {
        let o = &self.batch.opened;
        world.verify(o.opening().signer(&o.author), &self.batch.digest, &self.proof)
    }

    /// Something that proves one of the messages to anybody. See [`World::check_evidence`].
    pub fn evidence(&self, position: u64) -> Result<Vec<u8>, Refusal> {
        self.batch.evidence(position, &self.proof)
    }

    /// The same for a stream whose messages may arrive in any order. There the frame of the message is needed.
    pub fn evidence_from(&self, frame: &[u8]) -> Result<Vec<u8>, Refusal> {
        let (flags, mut b) = frame::body(frame, Type::Data)?;
        if b.take(8)? != &self.batch.opened.stream[..8] {
            return Err(Refusal::OtherStream);
        }
        let position = b.number(8)?;
        if flags != WAY {
            return Err(Refusal::NotThisKind);
        }
        let levels = b.number(1)? as usize;
        let way = b.take(levels * self.batch.opened.domain.width())?;
        self.batch.evidence_with(position, &[], way, &self.proof)
    }
}

/// A checkpoint that fits to what was read, but is not confirmed. Or one that never arrived, worked out from the
/// messages and the checkpoint after it.
struct Noted {
    /// How many of the hashes it and those before it cover.
    end: usize,
    digest: Digest,
    /// The checkpoint before it.
    previous: Digest,
    last: bool,
    /// How many claims about it are still to be checked. It is kept without any only for the sake of those after it.
    open: usize,
}

/// Every message comes, in order.
struct Every {
    /// The newest checkpoint that was confirmed.
    head: Digest,
    /// How many messages it and those before it cover.
    proven: u64,
    /// The hashes of the messages after it. Empty if the stream has no checkpoints.
    leaves: Vec<Digest>,
    salts: Salts,
    noted: Vec<Noted>,
    next: u64,
    ended: bool,
}

/// How many positions below the highest one are remembered when messages with tags come in any order.
const BEHIND: u64 = 1024;

/// Messages with tags come in any order.
struct Recent {
    /// One more than the highest position that was read.
    next: u64,
    /// Which of the last positions were read. The bit of a position is at its remainder.
    bits: [u64; BEHIND as usize / 64],
    end: Option<u64>,
}

/// A confirmed checkpoint of a stream whose messages come in any order.
struct Root {
    first: u64,
    count: usize,
    root: Digest,
    /// One bit for each message that was read.
    used: Vec<u64>,
}

/// How many checkpoints are kept when messages come in any order.
const KEEP: usize = 8;

/// Messages without a key come in any order.
struct Roots {
    kept: Vec<Root>,
    ended: bool,
}

enum Kept {
    Every(Every),
    Recent(Recent),
    Roots(Roots),
}

/// The receiving side of a stream. It belongs to one thread.
///
/// [`take`](Reader::take) costs a tag, a hash, or both. It never checks a signature, and never allocates for a message
/// once the stream is running.
pub struct Reader {
    opened: Arc<Opened>,
    signers: Signers,
    until: u64,
    window: usize,
    keys: Option<Keys>,
    kept: Kept,
    /// The version of the memory and the second in which the opening counted.
    seen: Option<(u64, u64)>,
}

impl Reader {
    /// Accept a stream. This checks one signature.
    pub fn open(world: &World<'_>, expect: &Expect<'_>, frame: &[u8]) -> Result<Reader, Refusal> {
        let (flags, mut b) = frame::body(frame, Type::Open)?;
        let (fields, shown) = (b.sized()?, b.sized()?);
        let opening = Opening::read(world.domain.width(), fields)?;
        if flags != 0 {
            return Err(Refusal::Malformed);
        }
        let author = match expect.author {
            Author::Known(a) if shown.is_empty() || shown == a => a.to_vec(),
            Author::Known(_) => return Err(Refusal::OtherAuthor),
            Author::Id(id) if id != opening.author => return Err(Refusal::OtherAuthor),
            Author::Id(id) if shown.is_empty() => world.memory.known(id).ok_or(Refusal::UnknownAuthority)?,
            Author::Id(_) => shown.to_vec(),
        };
        if *world.domain.id(&author) != *opening.author {
            return Err(Refusal::OtherAuthor);
        }
        opening.sane()?;
        let stream = world.domain.statement(Kind::Open, fields).digest;
        world.in_force(&opening, &stream)?;
        if !opening.audience.is_empty() && expect.me.is_none_or(|me| *world.domain.id(me) != *opening.audience) {
            return Err(Refusal::OtherReader);
        }
        if opening.answers != expect.invitation.map_or(&[][..], |i| i.digest()) {
            return Err(Refusal::OtherInvitation);
        }
        if opening.window > expect.window {
            return Err(Refusal::WindowTooLarge);
        }
        let proof = b.rest();
        let signers = world.signers(&author, &stream, proof)?;
        let keys = match expect.invitation {
            Some(i) => i.finish(opening.sealing)?,
            None if opening.sealing.is_empty() => None,
            None => return Err(Refusal::NoKey),
        };
        let kept = match (opening.order, &keys) {
            (Order::Every, _) => Kept::Every(Every {
                head: stream,
                proven: 0,
                leaves: Vec::new(),
                salts: Vec::new(),
                noted: Vec::new(),
                next: 0,
                ended: false,
            }),
            (Order::Any, Some(_)) => Kept::Recent(Recent::new()),
            (Order::Any, None) => Kept::Roots(Roots { kept: Vec::with_capacity(KEEP), ended: false }),
        };
        let (until, window) = (opening.until.min(signers.until), opening.window as usize);
        let opened =
            Opened { domain: world.domain.clone(), author, fields: fields.to_vec(), proof: proof.to_vec(), stream };
        Ok(Reader {
            keys: keys.map(|k| Keys::new(k, &stream)),
            opened: Arc::new(opened),
            signers,
            until,
            window,
            kept,
            seen: None,
        })
    }

    /// What the stream is known by.
    pub fn stream(&self) -> &Digest {
        &self.opened.stream
    }

    /// What the source laid down.
    pub fn opening(&self) -> Opening<'_> {
        self.opened.opening()
    }

    /// The authority that the stream comes from.
    pub fn author(&self) -> &[u8] {
        &self.opened.author
    }

    /// The authorities of the keys that signed the opening. If a grant was used, these are the keys of the grantee.
    pub fn signers(&self) -> &[Vec<u8>] {
        &self.signers.keys
    }

    /// The last second in which the stream counts. If a grant was used to open it, this is not after the end of the
    /// grant. A revocation can end the stream earlier.
    pub fn until(&self) -> u64 {
        self.until
    }

    /// Whether messages are encrypted.
    pub fn conceals(&self) -> bool {
        self.keys.as_ref().is_some_and(|k| k.conceals)
    }

    /// Everything below this position is proven by a signature. This counts for streams whose messages all come in order.
    pub fn proven(&self) -> u64 {
        if let Kept::Every(s) = &self.kept { s.proven } else { 0 }
    }

    /// Whether the source said that nothing follows. A checkpoint says so only once it is confirmed. If messages come
    /// in any order, some may still be on their way.
    pub fn ended(&self) -> bool {
        match &self.kept {
            Kept::Every(s) => s.ended,
            Kept::Recent(r) => r.end.is_some(),
            Kept::Roots(r) => r.ended,
        }
    }

    /// Read the next frame. An encrypted message is decrypted in place. What is refused does not change the reader, but
    /// the bytes of the frame may be overwritten.
    pub fn take<'f>(&mut self, world: &World<'_>, frame: &'f mut [u8]) -> Result<Event<'f>, Refusal> {
        let head = Header::read(frame)?.ok_or(Refusal::Malformed)?;
        if head.length as usize != frame.len() || frame.len() < HEAD + 8 {
            return Err(Refusal::Malformed);
        }
        if frame[HEAD..HEAD + 8] != self.opened.stream[..8] {
            return Err(Refusal::OtherStream);
        }
        self.in_force(world)?;
        match head.kind {
            Type::Data => self.data(head.flags, frame),
            Type::Checkpoint => {
                let claim = self.checkpoint(head.flags, &frame[HEAD + 8..])?;
                Ok(Event::Checkpoint(Box::new(claim)))
            }
            _ => Err(Refusal::Malformed),
        }
    }

    /// Whether the opening would still be accepted. It can only change with the time or with the memory.
    fn in_force(&mut self, world: &World<'_>) -> Result<(), Refusal> {
        let now = world.memory.version().map(|version| (version, world.now));
        if now.is_none() || now != self.seen {
            let o = &self.opened;
            world.in_force(&o.opening(), &o.stream)?;
            world.still(&o.author, &o.stream, &o.proof, &self.signers)?;
            self.seen = now;
        }
        Ok(())
    }

    fn data<'f>(&mut self, flags: u8, frame: &'f mut [u8]) -> Result<Event<'f>, Refusal> {
        if frame.len() < BEFORE {
            return Err(Refusal::Malformed);
        }
        let position = Cut::new(&frame[HEAD + 8..]).number(8)?;
        let domain = &self.opened.domain;
        match &mut self.kept {
            Kept::Every(s) => {
                if s.ended {
                    return Err(Refusal::Ended);
                }
                if position != s.next {
                    return Err(if position < s.next { Refusal::Repeated } else { Refusal::OutOfOrder });
                }
                // Twice the window, because the source goes on after a checkpoint that got lost on its way.
                if self.window > 0 && flags == 0 && s.leaves.len() - s.covered() >= 2 * self.window {
                    return Err(Refusal::CheckpointDue);
                }
                let Some(keys) = &mut self.keys else {
                    if flags != 0 {
                        return Err(Refusal::Malformed);
                    }
                    let content = &frame[BEFORE..];
                    s.leaves.push(domain.leaf(position, &[], content));
                    s.next += 1;
                    return Ok(Event::Unproven { position, content });
                };
                let content = keys.open(flags, position, frame)?;
                if flags == END {
                    s.ended = true;
                    return Ok(Event::End);
                }
                if self.window > 0 {
                    s.leaves.push(leaf(domain, keys, position, content, &mut s.salts));
                }
                s.next += 1;
                Ok(Event::Message { position, content })
            }
            Kept::Recent(r) => {
                if r.end.is_some_and(|end| end <= position) {
                    return Err(Refusal::Ended);
                }
                r.fresh(position)?;
                let content = self.keys.as_mut().ok_or(Refusal::NoKey)?.open(flags, position, frame)?;
                r.accept(position);
                if flags == END {
                    r.end = Some(position);
                    return Ok(Event::End);
                }
                Ok(Event::Message { position, content })
            }
            Kept::Roots(roots) => {
                if flags != WAY {
                    return Err(Refusal::Malformed);
                }
                let mut b = Cut::new(&frame[BEFORE..]);
                let levels = b.number(1)? as usize;
                let (hashes, content) = (b.take(levels * domain.width())?, b.rest());
                let none = if roots.too_late(position) { Refusal::TooLate } else { Refusal::NoCheckpoint };
                let root = roots.kept.iter_mut().find(|c| position >= c.first && below(position, c.first, c.count));
                let root = root.ok_or(none)?;
                let i = (position - root.first) as usize;
                if root.used[i / 64] >> (i % 64) & 1 == 1 {
                    return Err(Refusal::Repeated);
                }
                let leaf = domain.leaf(position, &[], content);
                if climb(domain.hash(), leaf, i as u64, root.count as u64, hashes) != Some(root.root) {
                    return Err(Refusal::NotInList);
                }
                root.used[i / 64] |= 1 << (i % 64);
                Ok(Event::Message { position, content })
            }
        }
    }

    fn checkpoint(&mut self, flags: u8, b: &[u8]) -> Result<Claim, Refusal> {
        let (domain, mut b) = (&self.opened.domain, Cut::new(b));
        let (first, count) = (b.number(8)?, b.number(4)? as usize);
        let (previous, root) = (Digest::new(b.take(domain.width())?)?, Digest::new(b.take(domain.width())?)?);
        if self.window == 0 {
            return Err(Refusal::NotThisKind);
        }
        if flags > END || count > self.window {
            return Err(Refusal::Malformed);
        }
        let last = flags == END;
        let (tree, salts) = match &mut self.kept {
            Kept::Every(s) => {
                if s.ended {
                    return Err(Refusal::Ended);
                }
                if count > 0 && !below(s.proven, first, count) {
                    return Err(Refusal::Repeated);
                }
                let from = first.checked_sub(s.proven).and_then(|from| usize::try_from(from).ok());
                let waiting = from.and_then(|from| s.leaves.get(from..)).ok_or(Refusal::OtherHistory)?;
                if count > waiting.len() || (last && count != waiting.len()) {
                    return Err(Refusal::OtherHistory);
                }
                let from = s.leaves.len() - waiting.len();
                let follows = s.ends().any(|end| end == (from, &previous));
                let missing = if follows { None } else { Some(s.missing(&self.opened, from, &previous)?) };
                let tree = Tree::of_leaves(domain.hash(), waiting[..count].to_vec());
                if tree.root() != root {
                    return Err(Refusal::OtherHistory);
                }
                s.noted.extend(missing);
                let salts = if s.salts.is_empty() { Vec::new() } else { s.salts[from..from + count].to_vec() };
                (Some(tree), salts)
            }
            Kept::Recent(_) => return Err(Refusal::NotThisKind),
            Kept::Roots(roots) => {
                roots.fits(first, count, &root)?;
                (None, Vec::new())
            }
        };
        let batch = Batch::new(self.opened.clone(), first, count, last, previous, root, tree, salts);
        if let Kept::Every(s) = &mut self.kept {
            let end = (first - s.proven) as usize + count;
            match s.noted.iter_mut().find(|n| n.digest == batch.digest) {
                Some(n) => n.open += 1,
                None => s.noted.push(Noted { end, digest: batch.digest, previous, last, open: 1 }),
            }
        }
        Ok(Claim { batch, proof: b.rest().to_vec() })
    }

    /// Check checkpoints and learn from them, both at once. See [`check`].
    pub fn settle(&mut self, world: &World<'_>, claims: &[impl AsRef<Claim>]) -> Result<(), Refusal> {
        self.learn(&check(world, claims))
    }

    /// Learn from checkpoints that were checked. Those that were not valid are forgotten, as if they had not arrived.
    /// The result is the reason for the newest of them. The others count all the same.
    ///
    /// A checkpoint that got lost or was changed on its way does no harm: the next one proves its messages as well.
    /// Only if two in a row are missing, the stream cannot go on.
    pub fn learn(&mut self, checked: &Checked) -> Result<(), Refusal> {
        for (digest, _) in &checked.invalid {
            self.forget(digest);
        }
        let first = checked.invalid.first().map_or(Ok(()), |(_, e)| Err(*e));
        checked.valid.iter().rev().fold(first, |result, p| result.and(self.confirm(p)))
    }

    fn confirm(&mut self, p: &Point) -> Result<(), Refusal> {
        if p.stream != self.opened.stream {
            return Err(Refusal::OtherStream);
        }
        match &mut self.kept {
            Kept::Every(s) => {
                let Some(i) = s.noted.iter().position(|n| n.digest == p.digest) else {
                    let known = p.count == 0 || !below(s.proven, p.first, p.count);
                    return if known { Ok(()) } else { Err(Refusal::NoCheckpoint) };
                };
                let Noted { end, digest, last, .. } = s.noted.remove(i);
                // What does not follow this one is either before it or was forged.
                let mut line = alloc::vec![digest];
                s.noted.retain_mut(|n| {
                    let follows = line.contains(&n.previous);
                    if follows {
                        line.push(n.digest);
                        n.end -= end;
                    }
                    follows
                });
                s.leaves.drain(..end);
                s.salts.drain(..end.min(s.salts.len()));
                s.proven += end as u64;
                s.head = digest;
                s.ended |= last;
                Ok(())
            }
            Kept::Recent(_) => Err(Refusal::NotThisKind),
            Kept::Roots(roots) => roots.add(p),
        }
    }

    fn forget(&mut self, digest: &Digest) {
        if let Kept::Every(s) = &mut self.kept {
            s.noted.iter_mut().filter(|n| n.digest == *digest).for_each(|n| n.open = n.open.saturating_sub(1));
            for i in (0..s.noted.len()).rev() {
                let n = &s.noted[i];
                if n.open == 0 && !s.noted[i + 1..].iter().any(|later| later.previous == n.digest) {
                    s.noted.remove(i);
                }
            }
        }
    }
}

impl Keys {
    /// The message, if the tag is right.
    fn open<'f>(&mut self, flags: u8, position: u64, frame: &'f mut [u8]) -> Result<&'f [u8], Refusal> {
        let end = frame.len().checked_sub(self.tag_len).filter(|end| *end >= BEFORE).ok_or(Refusal::Malformed)?;
        if flags > END || (flags == END && end > BEFORE) {
            return Err(Refusal::Malformed);
        }
        if self.sealing.open(position, frame) { Ok(&frame[BEFORE..end]) } else { Err(Refusal::BadTag) }
    }
}

impl Every {
    /// How many of the hashes are covered by checkpoints that may still be confirmed.
    fn covered(&self) -> usize {
        self.noted.iter().map(|n| n.end).max().unwrap_or(0)
    }

    /// Where the next checkpoint may begin, and the digest that it has to name.
    fn ends(&self) -> impl Iterator<Item = (usize, &Digest)> {
        let noted = self.noted.iter().filter(|n| !n.last).map(|n| (n.end, &n.digest));
        core::iter::once((0, &self.head)).chain(noted)
    }

    /// The checkpoint with this digest, if it covered the messages between one that is known and this hash. Nothing
    /// else can have this digest, so it is as good as if it had arrived.
    fn missing(&self, opened: &Opened, until: usize, digest: &Digest) -> Result<Noted, Refusal> {
        let domain = &opened.domain;
        let is_it = |(end, before): &(usize, &Digest)| {
            let Some(leaves) = self.leaves.get(*end..until) else { return false };
            let (first, count) = ((self.proven + *end as u64).to_be_bytes(), (leaves.len() as u32).to_be_bytes());
            let root = Tree::of_leaves(domain.hash(), leaves.to_vec()).root();
            domain.digest(Kind::Checkpoint, [&opened.stream, &first, &count, &[0], before, &root]) == *digest
        };
        let (_, before) = self.ends().find(is_it).ok_or(Refusal::OtherHistory)?;
        Ok(Noted { end: until, digest: *digest, previous: *before, last: false, open: 0 })
    }
}

impl Recent {
    fn new() -> Self {
        Recent { next: 0, bits: [0; BEHIND as usize / 64], end: None }
    }

    fn bit(p: u64) -> (usize, u64) {
        ((p % BEHIND / 64) as usize, 1 << (p % 64))
    }

    fn fresh(&self, p: u64) -> Result<(), Refusal> {
        let (word, bit) = Self::bit(p);
        match self.next.checked_sub(p) {
            None | Some(0) if p == u64::MAX => Err(Refusal::Malformed), // there is no number after it
            None | Some(0) => Ok(()),
            Some(1..=BEHIND) if self.bits[word] & bit == 0 => Ok(()),
            Some(1..=BEHIND) => Err(Refusal::Repeated),
            Some(_) => Err(Refusal::TooLate),
        }
    }

    fn accept(&mut self, p: u64) {
        let (word, bit) = Self::bit(p);
        if p >= self.next {
            // What was jumped over was not read. Its bits still belong to older positions.
            if p - self.next >= BEHIND {
                self.bits.fill(0);
            } else {
                for (word, bit) in (self.next..p).map(Self::bit) {
                    self.bits[word] &= !bit;
                }
            }
            self.next = p + 1;
        }
        self.bits[word] |= bit;
    }
}

/// Whether `p < first + count`, where the sum may be too large for a number.
fn below(p: u64, first: u64, count: usize) -> bool {
    p.checked_sub(first).is_none_or(|i| i < count as u64)
}

impl Root {
    fn overlaps(&self, first: u64, count: usize) -> bool {
        below(self.first, first, count) && below(first, self.first, self.count)
    }
}

impl Roots {
    /// Once enough checkpoints are kept, those that were given up are below all of them. Which of their messages were
    /// read is forgotten, so nothing that begins there counts any more.
    fn too_late(&self, position: u64) -> bool {
        self.kept.len() == KEEP && self.kept.iter().all(|c| position < c.first)
    }

    /// Whether a checkpoint could be added. No position is ever covered twice, or a message could be read twice.
    fn fits(&self, first: u64, count: usize, root: &Digest) -> Result<(), Refusal> {
        if count == 0 {
            return Ok(());
        }
        if self.kept.iter().any(|c| (c.first, c.count, &c.root) == (first, count, root)) {
            return Err(Refusal::Repeated);
        }
        if self.too_late(first) {
            return Err(Refusal::TooLate);
        }
        if self.kept.iter().any(|c| c.overlaps(first, count)) { Err(Refusal::OtherHistory) } else { Ok(()) }
    }

    fn add(&mut self, p: &Point) -> Result<(), Refusal> {
        match self.fits(p.first, p.count, &p.root) {
            Ok(()) => {}
            Err(Refusal::Repeated) => return Ok(()), // both copies came before one of them was checked
            Err(e) => return Err(e),
        }
        self.ended |= p.last;
        if p.count == 0 {
            return Ok(());
        }
        if self.kept.len() == KEEP {
            let lowest = (0..KEEP).min_by_key(|i| self.kept[*i].first).unwrap_or(0);
            self.kept.swap_remove(lowest);
        }
        self.kept.push(Root {
            first: p.first,
            count: p.count,
            root: p.root,
            used: alloc::vec![0; p.count.div_ceil(64)],
        });
        Ok(())
    }
}
