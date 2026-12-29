use alloc::vec::Vec;

use crate::{Cut, Digest, Refusal, bytes::put_sized};

/// How every frame begins: its length (4), a version (1), flags (1) and its type (2).
pub const HEAD: usize = 8;
/// What stands in front of a message: the head, the stream (8) and the position (8).
pub const BEFORE: usize = 24;

const VERSION: u8 = 1;
/// Flag: nothing follows.
pub(crate) const END: u8 = 1;
/// Flag: the message shows its way to a checkpoint.
pub(crate) const WAY: u8 = 2;

/// What a frame is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Type {
    /// From a reader: open a stream for me.
    Invite = 1,
    /// From a source: this is who speaks, to whom, and how.
    Open = 2,
    /// From a source: one message.
    Data = 3,
    /// From a source: these were the messages so far.
    Checkpoint = 4,
    /// For anybody: this message was part of a stream.
    Evidence = 5,
    /// For anybody: one authority lets another one sign for it.
    Grant = 6,
    /// For anybody: a grant or a stream is over, or all of them.
    Revocation = 7,
}

/// The beginning of a frame.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// How long the whole frame is.
    pub length: u32,
    /// What it is for.
    pub kind: Type,
    pub(crate) flags: u8,
}

impl Header {
    /// Read the first 8 bytes. With fewer there is no answer yet.
    pub fn read(b: &[u8]) -> Result<Option<Header>, Refusal> {
        let Some(mut cut) = b.get(..HEAD).map(Cut::new) else { return Ok(None) };
        let (length, version, flags) = (cut.number(4)? as u32, cut.number(1)? as u8, cut.number(1)? as u8);
        let kind = match cut.number(2)? {
            1 => Type::Invite,
            2 => Type::Open,
            3 => Type::Data,
            4 => Type::Checkpoint,
            5 => Type::Evidence,
            6 => Type::Grant,
            7 => Type::Revocation,
            _ => return Err(Refusal::Malformed),
        };
        if version != VERSION || (length as usize) < HEAD {
            return Err(Refusal::Malformed);
        }
        Ok(Some(Header { length, kind, flags }))
    }

    /// Whether nothing follows after this message or this checkpoint.
    pub fn last(&self) -> bool {
        self.flags & END != 0
    }

    /// The first bytes of the stream that a message or a checkpoint belongs to. This is for finding the right reader. The
    /// reader checks it again.
    pub fn stream(frame: &[u8]) -> Option<[u8; 8]> {
        frame.get(HEAD..HEAD + 8)?.try_into().ok()
    }

    /// The position of a message, or of the first message that a checkpoint covers.
    pub fn position(frame: &[u8]) -> Option<u64> {
        frame.get(HEAD + 8..BEFORE)?.try_into().ok().map(u64::from_be_bytes)
    }

    pub(crate) fn write(kind: Type, flags: u8, length: usize, out: &mut [u8]) -> Result<(), Refusal> {
        let length = u32::try_from(length).map_err(|_| Refusal::TooLong)?;
        out[..4].copy_from_slice(&length.to_be_bytes());
        out[4..6].copy_from_slice(&[VERSION, flags]);
        out[6..8].copy_from_slice(&(kind as u16).to_be_bytes());
        Ok(())
    }
}

/// One complete frame of this type.
pub(crate) fn body(frame: &[u8], kind: Type) -> Result<(u8, Cut<'_>), Refusal> {
    let head = Header::read(frame)?.ok_or(Refusal::Malformed)?;
    if head.length as usize != frame.len() || head.kind != kind {
        return Err(Refusal::Malformed);
    }
    Ok((head.flags, Cut::new(&frame[HEAD..])))
}

/// Put the head in front of a body that begins after [`HEAD`] bytes.
pub(crate) fn finish(mut frame: Vec<u8>, kind: Type, flags: u8) -> Result<Vec<u8>, Refusal> {
    let length = frame.len();
    Header::write(kind, flags, length, &mut frame)?;
    Ok(frame)
}

/// How the messages of a stream arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Order {
    /// All of them, one after another, as over TCP or in a file.
    Every = 0,
    /// Perhaps not all of them, in any order, as over UDP or multicast.
    Any = 1,
}

/// What a source laid down when it opened a stream.
#[derive(Clone, Copy, Debug)]
pub struct Opening<'a> {
    /// The hash of the authority that the stream comes from.
    pub author: &'a [u8],
    /// The epoch of the author.
    pub epoch: u64,
    /// Different for every stream of the author.
    pub nonce: &'a [u8],
    /// How messages arrive.
    pub order: Order,
    /// How many messages may wait for a checkpoint. 0: there are no checkpoints.
    pub window: u32,
    /// The hash of the only authority that this is meant for. Empty: whoever reads it.
    pub audience: &'a [u8],
    /// For the application.
    pub label: &'a [u8],
    /// The authority that signs the checkpoints. Empty: the author itself.
    pub signer: &'a [u8],
    /// The first second in which the stream counts.
    pub since: u64,
    /// The last one.
    pub until: u64,
    /// The digest of the invitation that this answers. Empty: there was none.
    pub answers: &'a [u8],
    /// How the keys were agreed: a seal, an agreement and its reply. Empty: there are no keys.
    pub sealing: &'a [u8],
}

impl<'a> Opening<'a> {
    pub(crate) fn read(width: usize, fields: &'a [u8]) -> Result<Self, Refusal> {
        let mut c = Cut::new(fields);
        let o = Opening {
            author: c.take(width)?,
            epoch: c.number(8)?,
            nonce: c.take(32)?,
            order: match c.number(1)? {
                0 => Order::Every,
                1 => Order::Any,
                _ => return Err(Refusal::Malformed),
            },
            window: c.number(4)? as u32,
            audience: c.sized()?,
            label: c.sized()?,
            signer: c.sized()?,
            since: c.number(8)?,
            until: c.number(8)?,
            answers: c.sized()?,
            sealing: c.sized()?,
        };
        c.end()?;
        Ok(o)
    }

    pub(crate) fn write(&self) -> Result<Vec<u8>, Refusal> {
        let mut f = self.author.to_vec();
        f.extend_from_slice(&self.epoch.to_be_bytes());
        f.extend_from_slice(self.nonce);
        f.push(self.order as u8);
        f.extend_from_slice(&self.window.to_be_bytes());
        [self.audience, self.label, self.signer].iter().try_for_each(|x| put_sized(&mut f, x))?;
        f.extend_from_slice(&self.since.to_be_bytes());
        f.extend_from_slice(&self.until.to_be_bytes());
        [self.answers, self.sealing].iter().try_for_each(|x| put_sized(&mut f, x))?;
        Ok(f)
    }

    /// Without tags only checkpoints can prove anything. With tags in any order there is nothing to checkpoint.
    pub(crate) fn sane(&self) -> Result<(), Refusal> {
        let fine = match (self.sealing.is_empty(), self.order) {
            (true, _) => self.window > 0,
            (false, Order::Any) => self.window == 0,
            (false, Order::Every) => true,
        };
        if fine { Ok(()) } else { Err(Refusal::NotThisKind) }
    }

    /// The authority whose proof a checkpoint needs.
    pub(crate) fn signer<'b>(&self, author: &'b [u8]) -> &'b [u8]
    where
        'a: 'b,
    {
        if self.signer.is_empty() { author } else { self.signer }
    }
}

/// A stream that was opened: everything that never changes about it.
pub(crate) struct Opened {
    pub domain: crate::Domain,
    pub author: Vec<u8>,
    pub fields: Vec<u8>,
    pub proof: Vec<u8>,
    pub stream: Digest,
}

impl Opened {
    pub fn opening(&self) -> Opening<'_> {
        Opening::read(self.domain.width(), &self.fields).expect("was read or written before")
    }
}
