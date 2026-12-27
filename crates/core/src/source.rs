use alloc::{boxed::Box, sync::Arc, vec::Vec};

use crate::{
    Answer, Digest, Domain, Kind, Opening, Order, Refusal, Sealing, Signer, Statement, Tree,
    bytes::put_sized,
    evidence,
    frame::{self, BEFORE, END, HEAD, Header, Opened, Type, WAY},
    module::Shared,
};

/// How a source wants to open a stream.
#[derive(Clone, Copy)]
pub struct Terms<'a> {
    /// How the messages will arrive.
    pub order: Order,
    /// How many messages may wait for a checkpoint. 0: there will be none.
    ///
    /// Checkpoints prove messages to everybody. Without a shared key they are the only proof, so there have to be some.
    /// With a key and any order there are none.
    pub window: u32,
    /// The only authority that this is meant for. An invitation decides this if there is one.
    pub audience: Option<&'a [u8]>,
    /// For the application.
    pub label: &'a [u8],
    /// Another authority that signs the checkpoints, usually a cheaper one.
    pub signer: Option<&'a [u8]>,
    /// The first second in which the stream counts.
    pub since: u64,
    /// The last one.
    pub until: u64,
    /// The current epoch of the author.
    pub epoch: u64,
    /// Random, and new for every stream.
    pub nonce: [u8; 32],
    /// Send the author's authority along, for readers that know only its hash.
    pub introduce: bool,
}

impl Terms<'_> {
    /// For everybody, until this second. All messages arrive in order, and at most 1,000 wait for a checkpoint.
    ///
    /// Change what does not fit: `Terms { window: 50, ..Terms::until(until, nonce) }`.
    pub fn until(until: u64, nonce: [u8; 32]) -> Self {
        let (order, window, epoch) = (Order::Every, 1000, 0);
        Terms {
            order,
            window,
            audience: None,
            label: b"",
            signer: None,
            since: 0,
            until,
            epoch,
            nonce,
            introduce: false,
        }
    }
}

/// The keys of a stream.
pub(crate) struct Keys {
    pub sealing: Box<dyn Sealing>,
    pub tag_len: usize,
    pub conceals: bool,
}

impl Keys {
    pub fn new((seal, secret): Shared, stream: &Digest) -> Self {
        Keys { sealing: seal.start(&secret, stream), tag_len: seal.tag_len(), conceals: seal.conceals() }
    }
}

/// The salts of the messages that wait for a checkpoint. There are none unless the messages are encrypted.
pub(crate) type Salts = Vec<[u8; 16]>;

/// A stream that still has to be signed.
pub struct Draft {
    opened: Opened,
    introduce: bool,
    keys: Option<Shared>,
}

impl Draft {
    /// The author has to sign the [`statement`](Draft::statement).
    pub fn new(domain: &Domain, author: &[u8], terms: &Terms<'_>, answer: Option<Answer>) -> Result<Self, Refusal> {
        let (id, audience) = (domain.id(author), terms.audience.map(|a| domain.id(a)));
        let (invitation, reader, sealing, keys) = match answer {
            Some(a) => (Some(a.invitation), a.reader.or(audience), a.sealing, a.keys),
            None => (None, audience, Vec::new(), None),
        };
        let opening = Opening {
            author: &id,
            epoch: terms.epoch,
            nonce: &terms.nonce,
            order: terms.order,
            window: terms.window,
            audience: reader.as_deref().unwrap_or_default(),
            label: terms.label,
            signer: terms.signer.unwrap_or_default(),
            since: terms.since,
            until: terms.until,
            answers: invitation.as_deref().unwrap_or_default(),
            sealing: &sealing,
        };
        opening.sane()?;
        let fields = opening.write()?;
        let stream = domain.statement(Kind::Open, &fields).digest;
        let opened = Opened { domain: domain.clone(), author: author.to_vec(), fields, proof: Vec::new(), stream };
        Ok(Draft { opened, introduce: terms.introduce, keys })
    }

    /// What the author has to sign.
    pub fn statement(&self) -> Statement<'_> {
        Statement { kind: Kind::Open, content: &self.opened.fields, digest: self.opened.stream }
    }

    /// The stream, and the first frame to send.
    pub fn open(self, proof: Vec<u8>) -> Result<(Source, Vec<u8>), Refusal> {
        let mut opened = self.opened;
        let mut f = alloc::vec![0; HEAD];
        put_sized(&mut f, &opened.fields)?;
        put_sized(&mut f, if self.introduce { &opened.author } else { &[] })?;
        f.extend_from_slice(&proof);
        opened.proof = proof;
        let frame = frame::finish(f, Type::Open, 0)?;
        let (order, window) = (opened.opening().order, opened.opening().window);
        let source = Source {
            order,
            window: window as usize,
            keys: self.keys.map(|k| Keys::new(k, &opened.stream)),
            next: 0,
            announced: 0,
            head: opened.stream,
            leaves: Vec::new(),
            salts: Vec::new(),
            ended: false,
            opened: Arc::new(opened),
        };
        Ok((source, frame))
    }
}

/// The sending side of a stream. It belongs to one thread.
///
/// [`data`](Source::data) costs a tag, a hash, or both, and never allocates once the stream is running.
/// [`cut`](Source::cut) collects what was sent since the last time, so that one signature covers all of it.
pub struct Source {
    opened: Arc<Opened>,
    order: Order,
    window: usize,
    keys: Option<Keys>,
    next: u64,
    /// Messages below this position are covered by checkpoints that were sent, not just cut.
    announced: u64,
    /// The newest checkpoint.
    head: Digest,
    leaves: Vec<Digest>,
    salts: Salts,
    ended: bool,
}

impl Source {
    /// Open a stream with a signer that is at hand.
    pub fn open(
        domain: &Domain,
        author: &dyn Signer,
        terms: &Terms<'_>,
        answer: Option<Answer>,
    ) -> Result<(Source, Vec<u8>), Refusal> {
        let draft = Draft::new(domain, author.authority(), terms, answer)?;
        let proof = author.prove(&draft.statement())?;
        draft.open(proof)
    }

    /// What the stream is known by.
    pub fn stream(&self) -> &Digest {
        &self.opened.stream
    }

    /// The statement that the author signed. Its content is needed to revoke the stream.
    pub fn statement(&self) -> Statement<'_> {
        Statement { kind: Kind::Open, content: &self.opened.fields, digest: self.opened.stream }
    }

    /// How many messages were sent.
    pub fn sent(&self) -> u64 {
        self.next
    }

    /// How many messages the next batch would cover.
    pub fn waiting(&self) -> usize {
        self.leaves.len()
    }

    /// How many more messages fit before a checkpoint has to be sent. `None`: there is no limit.
    pub fn room(&self) -> Option<usize> {
        let used = match self.order {
            Order::Every => (self.next - self.announced) as usize,
            Order::Any => self.leaves.len(),
        };
        (self.window > 0).then(|| self.window - used)
    }

    /// How many bytes a frame has besides the message.
    pub fn overhead(&self) -> usize {
        BEFORE + self.keys.as_ref().map_or(0, |k| k.tag_len)
    }

    /// Write the frame for the next message to the beginning of `out`, and say how long it is.
    pub fn data(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize, Refusal> {
        let n = message.len() + self.overhead();
        let frame = out.get_mut(..n).ok_or(Refusal::NoSpace)?;
        frame[BEFORE..BEFORE + message.len()].copy_from_slice(message);
        self.data_in_place(frame)?;
        Ok(n)
    }

    /// The same without copying: `frame` has exactly the length of the frame, and the message is already in it, after
    /// [`BEFORE`] bytes. The rest is filled in.
    pub fn data_in_place(&mut self, frame: &mut [u8]) -> Result<(), Refusal> {
        if self.order == Order::Any && self.keys.is_none() {
            return Err(Refusal::WrongForm); // see `add`
        }
        if self.room() == Some(0) {
            return Err(Refusal::CheckpointDue);
        }
        self.write(frame, 0)
    }

    /// Tell a reader with a key that nothing follows. A stream with checkpoints ends with the last one of them instead.
    pub fn end(&mut self, out: &mut [u8]) -> Result<usize, Refusal> {
        if self.keys.is_none() || self.window > 0 {
            return Err(Refusal::WrongForm);
        }
        let n = self.overhead();
        self.write(out.get_mut(..n).ok_or(Refusal::NoSpace)?, END)?;
        self.ended = true;
        Ok(n)
    }

    fn write(&mut self, frame: &mut [u8], flags: u8) -> Result<(), Refusal> {
        if self.ended {
            return Err(Refusal::Ended);
        }
        if frame.len() < self.overhead() {
            return Err(Refusal::NoSpace);
        }
        Header::write(Type::Data, flags, frame.len(), frame)?;
        frame[HEAD..HEAD + 8].copy_from_slice(&self.opened.stream[..8]);
        frame[HEAD + 8..BEFORE].copy_from_slice(&self.next.to_be_bytes());
        let Some(keys) = &mut self.keys else {
            self.leaves.push(self.opened.domain.leaf(self.next, &[], &frame[BEFORE..]));
            self.next += 1;
            return Ok(());
        };
        if self.window > 0 {
            let message = &frame[BEFORE..frame.len() - keys.tag_len];
            self.leaves.push(leaf(&self.opened.domain, keys, self.next, message, &mut self.salts));
        }
        keys.sealing.seal(self.next, frame);
        self.next += 1;
        Ok(())
    }

    /// For a stream without a key whose messages may arrive in any order. Each of them has to show its way to a
    /// checkpoint, so it is only counted here, and sent with [`Batch::data`] later. The result is its position.
    pub fn add(&mut self, message: &[u8]) -> Result<u64, Refusal> {
        if self.order == Order::Every || self.keys.is_some() {
            return Err(Refusal::WrongForm); // see `data`
        }
        if self.ended {
            return Err(Refusal::Ended);
        }
        if self.room() == Some(0) {
            return Err(Refusal::CheckpointDue);
        }
        self.leaves.push(self.opened.domain.leaf(self.next, &[], message));
        self.next += 1;
        Ok(self.next - 1)
    }

    /// Collect all messages that wait for a checkpoint. With `last`, nothing may follow.
    ///
    /// The batch has to be signed, and then [`checkpoint`](Source::checkpoint) makes the frame. This may take a while: the
    /// stream goes on in the meantime as long as there is room, and even the next batch can be cut before this one is
    /// signed.
    pub fn cut(&mut self, last: bool) -> Result<Batch, Refusal> {
        if self.window == 0 {
            return Err(Refusal::WrongForm);
        }
        if self.ended {
            return Err(Refusal::Ended);
        }
        if self.leaves.is_empty() && !last {
            return Err(Refusal::NothingNew);
        }
        let count = self.leaves.len();
        // The buffer is kept, so that sending does not have to allocate again.
        let leaves = self.leaves.drain(..).collect();
        let tree = Tree::of_leaves(self.opened.domain.hash(), leaves);
        let salts = self.salts.drain(..).collect();
        let first = self.next - count as u64;
        let batch = Batch::new(self.opened.clone(), first, count, last, self.head, tree.root(), Some(tree), salts);
        self.head = batch.digest;
        self.ended = last;
        Ok(batch)
    }

    /// Nobody signed the newest batch, so its messages wait again, together with those that came after it. They keep their
    /// positions. Do not use this if the checkpoint was sent.
    pub fn put_back(&mut self, batch: &Batch) -> Result<(), Refusal> {
        if batch.opened.stream != self.opened.stream {
            return Err(Refusal::OtherStream);
        }
        if batch.digest != self.head || batch.first < self.announced {
            return Err(Refusal::OutOfOrder);
        }
        if batch.count + self.leaves.len() > self.window {
            return Err(Refusal::CheckpointDue);
        }
        self.leaves.splice(0..0, batch.tree()?.leaves()[..batch.count].iter().copied());
        self.salts.splice(0..0, batch.salts.iter().copied());
        self.head = batch.previous;
        self.ended = false;
        Ok(())
    }

    /// The frame for a batch that was signed. Send it after the messages that it covers. If all messages arrive in order,
    /// so do the checkpoints, and only now there is room for new messages.
    pub fn checkpoint(&mut self, batch: &Batch, proof: &[u8]) -> Result<Vec<u8>, Refusal> {
        if batch.opened.stream != self.opened.stream {
            return Err(Refusal::OtherStream);
        }
        if self.order == Order::Every {
            if batch.first != self.announced {
                return Err(Refusal::OutOfOrder);
            }
            self.announced += batch.count as u64;
        }
        batch.frame(proof)
    }
}

/// The hash that stands for a message in a checkpoint of a stream with a key.
pub(crate) fn leaf(domain: &Domain, keys: &mut Keys, position: u64, message: &[u8], salts: &mut Salts) -> Digest {
    if !keys.conceals {
        return domain.leaf(position, &[], message);
    }
    let mut salt = [0; 16];
    keys.sealing.salt(position, &mut salt);
    salts.push(salt);
    domain.leaf(position, &salt, message)
}

/// Some messages of a stream that one checkpoint covers.
pub struct Batch {
    pub(crate) opened: Arc<Opened>,
    pub(crate) first: u64,
    pub(crate) count: usize,
    pub(crate) last: bool,
    pub(crate) digest: Digest,
    pub(crate) root: Digest,
    previous: Digest,
    content: Vec<u8>,
    /// A reader of messages in any order does not know all of them.
    tree: Option<Tree>,
    salts: Salts,
}

impl Batch {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        opened: Arc<Opened>,
        first: u64,
        count: usize,
        last: bool,
        previous: Digest,
        root: Digest,
        tree: Option<Tree>,
        salts: Salts,
    ) -> Self {
        let mut content = opened.stream.to_vec();
        content.extend_from_slice(&first.to_be_bytes());
        content.extend_from_slice(&(count as u32).to_be_bytes());
        content.push(u8::from(last));
        content.extend_from_slice(&previous);
        content.extend_from_slice(&root);
        let digest = opened.domain.statement(Kind::Checkpoint, &content).digest;
        Batch { opened, first, count, last, digest, root, previous, content, tree, salts }
    }

    /// The position of the first message.
    pub fn first(&self) -> u64 {
        self.first
    }

    /// How many messages there are.
    pub fn count(&self) -> usize {
        self.count
    }

    /// What has to be signed, by the author or by the signer that the stream names.
    pub fn statement(&self) -> Statement<'_> {
        Statement { kind: Kind::Checkpoint, content: &self.content, digest: self.digest }
    }

    fn frame(&self, proof: &[u8]) -> Result<Vec<u8>, Refusal> {
        let mut f = alloc::vec![0; HEAD];
        f.extend_from_slice(&self.opened.stream[..8]);
        f.extend_from_slice(&self.first.to_be_bytes());
        f.extend_from_slice(&(self.count as u32).to_be_bytes());
        f.extend_from_slice(&self.previous);
        f.extend_from_slice(&self.root);
        f.extend_from_slice(proof);
        frame::finish(f, Type::Checkpoint, if self.last { END } else { 0 })
    }

    fn index(&self, position: u64) -> Result<usize, Refusal> {
        let i = position.checked_sub(self.first).and_then(|i| usize::try_from(i).ok());
        i.filter(|i| *i < self.count).ok_or(Refusal::NoCheckpoint)
    }

    fn tree(&self) -> Result<&Tree, Refusal> {
        self.tree.as_ref().ok_or(Refusal::WrongForm)
    }

    /// The most bytes that a frame from [`data`](Batch::data) has besides the message.
    pub fn overhead(&self) -> usize {
        BEFORE + 1 + self.opened.domain.width() * self.count.max(1).next_power_of_two().ilog2() as usize
    }

    /// Write the frame for one message of a stream without a key whose messages may arrive in any order to the beginning
    /// of `out`, and say how long it is. It can be read as soon as the checkpoint is known. `message` has to be the one
    /// that was added at this position.
    pub fn data(&self, position: u64, message: &[u8], out: &mut [u8]) -> Result<usize, Refusal> {
        let (i, tree) = (self.index(position)?, self.tree()?);
        let mut n = BEFORE + 1;
        let mut levels = 0;
        for (_, other) in tree.path(i) {
            out.get_mut(n..n + other.len()).ok_or(Refusal::NoSpace)?.copy_from_slice(&other);
            n += other.len();
            levels += 1;
        }
        out.get_mut(n..n + message.len()).ok_or(Refusal::NoSpace)?.copy_from_slice(message);
        n += message.len();
        Header::write(Type::Data, WAY, n, out)?;
        out[HEAD..HEAD + 8].copy_from_slice(&self.opened.stream[..8]);
        out[HEAD + 8..BEFORE].copy_from_slice(&position.to_be_bytes());
        out[BEFORE] = levels;
        Ok(n)
    }

    /// Something that proves one message of this batch to anybody, without the rest of the stream. `proof` is the one
    /// that was made for the [`statement`](Batch::statement).
    pub fn evidence(&self, position: u64, proof: &[u8]) -> Result<Vec<u8>, Refusal> {
        let way: Vec<u8> = self.tree()?.path(self.index(position)?).flat_map(|(_, d)| d.to_vec()).collect();
        let salt = self.salts.get(self.index(position)?).map_or(&[][..], |s| s);
        self.evidence_with(position, salt, &way, proof)
    }

    pub(crate) fn evidence_with(
        &self,
        position: u64,
        salt: &[u8],
        way: &[u8],
        proof: &[u8],
    ) -> Result<Vec<u8>, Refusal> {
        evidence::write(&self.opened, self.first, self.count, self.last, &self.previous, proof, position, salt, way)
    }
}
