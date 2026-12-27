use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};

use crate::{
    Batch, Cut, Digest, Invitation, Kind, Opening, Order, Refusal, Statement, Tree, World,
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
}

/// The result of checking some checkpoints of a stream. Only [`check`] makes it, and [`Reader::learn`] takes it.
pub struct Checked {
    valid: Vec<Point>,
    invalid: Vec<(Digest, Refusal)>,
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
    let mut result = Checked { valid: Vec::new(), invalid: Vec::new() };
    for claim in claims.iter().rev().map(AsRef::as_ref) {
        let (b, o) = (&claim.batch, claim.batch.opened.opening());
        match world.verify(o.signer(&b.opened.author), &b.digest, &claim.proof) {
            Ok(()) => {
                let (stream, digest, root) = (b.opened.stream, b.digest, b.root);
                result.valid.push(Point { stream, digest, root, first: b.first, count: b.count });
                if o.order == Order::Every {
                    break;
                }
            }
            Err(e) => result.invalid.push((b.digest, e)),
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
            return Err(Refusal::WrongForm);
        }
        let levels = b.number(1)? as usize;
        let way = b.take(levels * self.batch.opened.domain.width())?;
        self.batch.evidence_with(position, &[], way, &self.proof)
    }
}

/// A checkpoint that fits, but is not confirmed.
struct Noted {
    /// How many of the hashes it and those before it cover.
    end: usize,
    digest: Digest,
    last: bool,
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

enum Kept {
    Every(Every),
    Recent(Recent),
    Roots(VecDeque<Root>),
}

/// How many checkpoints are kept when messages come in any order.
const KEEP: usize = 8;

/// The receiving side of a stream. It belongs to one thread.
///
/// [`take`](Reader::take) costs a tag, a hash, or both. It never checks a signature, and never allocates for a message
/// once the stream is running.
pub struct Reader {
    opened: Arc<Opened>,
    since: u64,
    until: u64,
    window: usize,
    keys: Option<Keys>,
    kept: Kept,
    /// The version of the memory in which the stream was not revoked.
    seen: Option<u64>,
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
        world.verify(&author, &stream, proof)?;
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
            (Order::Any, None) => Kept::Roots(VecDeque::with_capacity(KEEP)),
        };
        let (since, until, window) = (opening.since, opening.until, opening.window as usize);
        let opened =
            Opened { domain: world.domain.clone(), author, fields: fields.to_vec(), proof: proof.to_vec(), stream };
        Ok(Reader {
            keys: keys.map(|k| Keys::new(k, &stream)),
            opened: Arc::new(opened),
            since,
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

    /// Whether messages are encrypted.
    pub fn conceals(&self) -> bool {
        self.keys.as_ref().is_some_and(|k| k.conceals)
    }

    /// Everything below this position is proven by a signature. This counts for streams whose messages all come in order.
    pub fn proven(&self) -> u64 {
        if let Kept::Every(s) = &self.kept { s.proven } else { 0 }
    }

    /// Whether the source said that nothing follows.
    pub fn ended(&self) -> bool {
        match &self.kept {
            Kept::Every(s) => s.over(),
            Kept::Recent(r) => r.end.is_some(),
            Kept::Roots(_) => false,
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
            _ => Err(Refusal::WrongForm),
        }
    }

    fn in_force(&mut self, world: &World<'_>) -> Result<(), Refusal> {
        let version = world.memory.version();
        if version.is_none() || version != self.seen {
            world.in_force(&self.opened.opening(), &self.opened.stream)?;
            self.seen = version;
        }
        if world.now < self.since || self.until < world.now { Err(Refusal::NotNow) } else { Ok(()) }
    }

    fn data<'f>(&mut self, flags: u8, frame: &'f mut [u8]) -> Result<Event<'f>, Refusal> {
        if frame.len() < BEFORE {
            return Err(Refusal::Malformed);
        }
        let position = Cut::new(&frame[HEAD + 8..]).number(8)?;
        let domain = &self.opened.domain;
        match &mut self.kept {
            Kept::Every(s) => {
                if s.over() {
                    return Err(Refusal::Ended);
                }
                if position != s.next {
                    return Err(if position < s.next { Refusal::Repeated } else { Refusal::OutOfOrder });
                }
                if self.window > 0 && flags == 0 && s.leaves.len() - s.covered() >= self.window {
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
                if !r.fresh(position) {
                    return Err(Refusal::Repeated);
                }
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
                let root = roots.iter_mut().find(|c| position >= c.first && below(position, c.first, c.count));
                let root = root.ok_or(Refusal::NoCheckpoint)?;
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
        if flags > END || count > self.window {
            return Err(if self.window == 0 { Refusal::WrongForm } else { Refusal::Malformed });
        }
        let last = flags == END;
        let (tree, salts) = match &mut self.kept {
            Kept::Every(s) => {
                if s.over() {
                    return Err(Refusal::Ended);
                }
                let from = s.covered();
                let waiting = &s.leaves[from..];
                let fits = first == s.proven + from as u64 && previous == *s.newest();
                if !fits || count > waiting.len() || (last && count != waiting.len()) {
                    return Err(Refusal::OtherHistory);
                }
                let tree = Tree::of_leaves(domain.hash(), waiting[..count].to_vec());
                if tree.root() != root {
                    return Err(Refusal::OtherHistory);
                }
                let salts = if s.salts.is_empty() { Vec::new() } else { s.salts[from..from + count].to_vec() };
                (Some(tree), salts)
            }
            Kept::Recent(_) => return Err(Refusal::WrongForm),
            Kept::Roots(roots) => {
                if roots.iter().any(|c| c.overlaps(first, count)) {
                    return Err(Refusal::OtherHistory);
                }
                (None, Vec::new())
            }
        };
        let batch = Batch::new(self.opened.clone(), first, count, last, previous, root, tree, salts);
        if let Kept::Every(s) = &mut self.kept {
            s.noted.push(Noted { end: s.covered() + count, digest: batch.digest, last });
        }
        Ok(Claim { batch, proof: b.rest().to_vec() })
    }

    /// Check checkpoints and learn from them, both at once. See [`check`].
    pub fn settle(&mut self, world: &World<'_>, claims: &[impl AsRef<Claim>]) -> Result<(), Refusal> {
        self.learn(&check(world, claims))
    }

    /// Learn from checkpoints that were checked. Those that were not valid are forgotten, as if they had not arrived,
    /// and so is everything that was built on them. The result is the reason for the newest of them.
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
                let Noted { end, digest, last } = s.noted[i];
                s.noted.drain(..=i);
                s.noted.iter_mut().for_each(|n| n.end -= end);
                s.leaves.drain(..end);
                s.salts.drain(..end.min(s.salts.len()));
                s.proven += end as u64;
                s.head = digest;
                s.ended |= last;
            }
            Kept::Recent(_) => return Err(Refusal::WrongForm),
            Kept::Roots(roots) => {
                if roots.iter().any(|c| c.overlaps(p.first, p.count)) {
                    return Err(Refusal::OtherHistory);
                }
                roots.truncate(KEEP - 1);
                let used = alloc::vec![0; p.count.div_ceil(64)];
                roots.push_front(Root { first: p.first, count: p.count, root: p.root, used });
            }
        }
        Ok(())
    }

    fn forget(&mut self, digest: &Digest) {
        if let Kept::Every(s) = &mut self.kept {
            let n = s.noted.iter().position(|n| n.digest == *digest).unwrap_or(s.noted.len());
            s.noted.truncate(n);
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
    /// How many of the hashes some checkpoint covers.
    fn covered(&self) -> usize {
        self.noted.last().map_or(0, |n| n.end)
    }

    fn newest(&self) -> &Digest {
        self.noted.last().map_or(&self.head, |n| &n.digest)
    }

    fn over(&self) -> bool {
        self.ended || self.noted.last().is_some_and(|n| n.last)
    }
}

impl Recent {
    fn new() -> Self {
        Recent { next: 0, bits: [0; BEHIND as usize / 64], end: None }
    }

    fn bit(p: u64) -> (usize, u64) {
        ((p % BEHIND / 64) as usize, 1 << (p % 64))
    }

    fn fresh(&self, p: u64) -> bool {
        let (word, bit) = Self::bit(p);
        match self.next.checked_sub(p) {
            None | Some(0) => p < u64::MAX,
            Some(1..=BEHIND) => self.bits[word] & bit == 0,
            Some(_) => false,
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
