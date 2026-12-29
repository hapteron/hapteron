use std::{mem, sync::Arc};

use hapteron::{Checked, Claim, Event, Expect, Reader, Refusal, check};

use crate::{Place, Pool, Ticket};

/// What a frame brought.
pub enum Received<'f> {
    /// A genuine message.
    Message {
        /// Counted from 0.
        position: u64,
        /// What the source said.
        content: &'f [u8],
    },
    /// The next message of a stream without a key. It is genuine once [`Reader::proven`] is above its position.
    Unproven {
        /// Counted from 0.
        position: u64,
        /// What the source is supposed to have said.
        content: &'f [u8],
    },
    /// A checkpoint. Its signature is being checked. Keep it if you want to prove messages to somebody else later. If
    /// several of them wait, only the newest signature is checked, so ask [`Claim::check`] before you rely on another one.
    Checkpoint(Arc<Claim>),
    /// The source says that nothing follows.
    End,
}

/// A reader whose checkpoints are checked in the background.
///
/// While one signature is being checked, further checkpoints gather. The next check covers all of them.
pub struct Follower {
    reader: Reader,
    place: Place,
    pool: Pool,
    waiting: Vec<Arc<Claim>>,
    checking: Option<Ticket<Checked>>,
}

impl Follower {
    /// Accept a stream. This checks the signature of its first frame at once.
    pub fn open(place: Place, pool: Pool, expect: &Expect<'_>, frame: &[u8]) -> Result<Self, Refusal> {
        let reader = Reader::open(&place.world(), expect, frame)?;
        Ok(Follower { reader, place, pool, waiting: Vec::new(), checking: None })
    }

    /// The reader itself.
    pub fn reader(&self) -> &Reader {
        &self.reader
    }

    /// Give the reader back. Checks that are not done are forgotten: see [`wait`](Follower::wait).
    pub fn into_reader(self) -> Reader {
        self.reader
    }

    /// Read the next frame. What is refused does not change the reader, but the bytes of the frame may be overwritten.
    pub fn take<'f>(&mut self, frame: &'f mut [u8]) -> Result<Received<'f>, Refusal> {
        Ok(match self.reader.take(&self.place.world(), frame)? {
            Event::Message { position, content } => Received::Message { position, content },
            Event::Unproven { position, content } => Received::Unproven { position, content },
            Event::End => Received::End,
            Event::Checkpoint(claim) => {
                let claim = Arc::<Claim>::from(claim);
                self.waiting.push(claim.clone());
                self.start();
                Received::Checkpoint(claim)
            }
        })
    }

    /// Learn from checks that are done, and start the next one. If the signature of a checkpoint was wrong, this says why.
    /// That does no harm, because the next checkpoint proves the same messages. If two in a row are missing or wrong, a
    /// stream in order cannot go on, and has to be opened again.
    pub fn poll(&mut self) -> Result<(), Refusal> {
        let Some(result) = self.checking.as_mut().and_then(Ticket::take) else { return Ok(()) };
        self.learn(result)
    }

    /// Wait until every checkpoint that arrived is checked. If there is an error, some may be left: see
    /// [`poll`](Follower::poll).
    pub fn wait(&mut self) -> Result<(), Refusal> {
        while let Some(t) = &mut self.checking {
            let result = t.wait_again();
            self.learn(result)?;
        }
        Ok(())
    }

    fn learn(&mut self, result: Result<Checked, Refusal>) -> Result<(), Refusal> {
        self.checking = None;
        let result = result.and_then(|c| self.reader.learn(&c));
        self.start();
        result
    }

    fn start(&mut self) {
        if self.checking.is_none() && !self.waiting.is_empty() {
            let (place, claims) = (self.place.clone(), mem::take(&mut self.waiting));
            self.checking = Some(self.pool.run(move || Ok(check(&place.world(), &claims))));
        }
    }
}
