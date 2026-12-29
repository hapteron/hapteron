use alloc::vec::Vec;

use crate::{
    Digest, Kind, Opening, Refusal, World,
    bytes::put_sized,
    frame::{self, END, HEAD, Opened, Type},
    tree::climb,
};

/// What a piece of evidence shows about a message.
#[derive(Clone, Copy, Debug)]
pub struct Shown<'a> {
    /// The stream that it was part of.
    pub stream: Digest,
    /// What was laid down for that stream.
    pub opening: Opening<'a>,
    /// Which message it was, counted from 0. If the author signed something else at this position of the same stream as
    /// well, then both pieces of evidence together show that it did.
    pub position: u64,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn write(
    opened: &Opened,
    first: u64,
    count: usize,
    last: bool,
    previous: &Digest,
    proof: &[u8],
    position: u64,
    salt: &[u8],
    way: &[u8],
) -> Result<Vec<u8>, Refusal> {
    let mut f = alloc::vec![0; HEAD];
    put_sized(&mut f, &opened.fields)?;
    // An author that signs the checkpoints itself signs the stream along with them.
    put_sized(&mut f, if opened.opening().signer.is_empty() { &[] } else { &opened.proof })?;
    f.extend_from_slice(&first.to_be_bytes());
    f.extend_from_slice(&(count as u32).to_be_bytes());
    f.extend_from_slice(previous);
    put_sized(&mut f, proof)?;
    f.extend_from_slice(&position.to_be_bytes());
    f.push(salt.len() as u8);
    f.extend_from_slice(salt);
    f.extend_from_slice(way);
    frame::finish(f, Type::Evidence, if last { END } else { 0 })
}

impl World<'_> {
    /// Was `message` part of a stream of `author`? Anybody can ask this, without having seen the stream.
    ///
    /// As with every proof, the answer is for the time `now`: evidence does not outlive the stream's own limit, and a
    /// stream that was revoked proves nothing. To judge an old piece, use the time at which it is known to have existed.
    pub fn check_evidence<'f>(&self, author: &[u8], message: &[u8], evidence: &'f [u8]) -> Result<Shown<'f>, Refusal> {
        let width = self.domain.width();
        let (flags, mut b) = frame::body(evidence, Type::Evidence)?;
        let (fields, opened) = (b.sized()?, b.sized()?);
        let (first, count, previous, proof) = (b.number(8)?, b.number(4)?, b.take(width)?, b.sized()?);
        let position = b.number(8)?;
        let salt = b.number(1).and_then(|n| b.take(n as usize))?;
        let opening = Opening::read(width, fields)?;
        if flags > END {
            return Err(Refusal::Malformed);
        }
        if *self.domain.id(author) != *opening.author {
            return Err(Refusal::OtherAuthor);
        }
        let index = position.checked_sub(first).filter(|i| *i < count).ok_or(Refusal::NoCheckpoint)?;
        let leaf = self.domain.leaf(position, salt, message);
        let root = climb(self.domain.hash(), leaf, index, count, b.rest()).ok_or(Refusal::Malformed)?;
        let stream = self.domain.statement(Kind::Open, fields).digest;
        self.in_force(&opening, &stream)?;
        if opening.signer.is_empty() {
            if !opened.is_empty() {
                return Err(Refusal::Malformed);
            }
        } else {
            self.verify(author, &stream, opened)?;
        }
        let (first, count) = (first.to_be_bytes(), (count as u32).to_be_bytes());
        let digest = self.domain.digest(Kind::Checkpoint, [&stream, &first, &count, &[flags], previous, &root]);
        self.verify(opening.signer(author), &digest, proof)?;
        Ok(Shown { stream, opening, position })
    }
}
