use std::{
    mem,
    sync::Arc,
    time::{Duration, Instant},
};

use hapteron::{Answer, Batch, Draft, Order, Refusal, Source, Terms};

use crate::{Place, SignLater, Ticket};

/// Where frames go. They have to leave in the order in which they come.
type Emit<'a> = &'a mut dyn FnMut(&[u8]);

struct Signing {
    batch: Batch,
    proof: Ticket<Vec<u8>>,
    /// Messages that leave together with the checkpoint.
    held: Vec<Vec<u8>>,
}

/// A stream whose checkpoints are signed in the background.
///
/// All four kinds of streams are used in the same way: [`send`](Publisher::send) for every message,
/// [`poll`](Publisher::poll) when there is nothing to send, [`finish`](Publisher::finish) at the end. As soon as the
/// signer is free, everything that was sent in the meantime goes into the next checkpoint.
pub struct Publisher {
    place: Place,
    source: Source,
    signer: Arc<dyn SignLater>,
    window: usize,
    /// Messages can only leave with their checkpoint.
    holds: bool,
    patience: Duration,
    /// When the oldest message that waits for a checkpoint was seen.
    since: Option<Instant>,
    signing: Option<Signing>,
    held: Vec<Vec<u8>>,
    last: bool,
    frame: Vec<u8>,
}

impl Publisher {
    /// Open a stream. The author signs the opening, and the checkpoints as well unless the terms name another authority:
    /// that one has to be `signer` then. The result contains the first frame.
    pub fn open(
        place: Place,
        author: &dyn SignLater,
        signer: Arc<dyn SignLater>,
        terms: &Terms<'_>,
        answer: Option<Answer>,
    ) -> Result<(Self, Vec<u8>), Refusal> {
        if signer.authority() != terms.signer.unwrap_or(author.authority()) {
            return Err(Refusal::OtherKey);
        }
        let draft = Draft::new(&place.world(), author.authority(), terms, answer)?;
        let proof = author.submit(&draft.statement()).wait()?;
        let (source, frame) = draft.open(&place.world(), proof)?;
        let publisher = Publisher {
            place,
            source,
            signer,
            window: terms.window as usize,
            holds: terms.order == Order::Any && terms.window > 0,
            patience: Duration::ZERO,
            since: None,
            signing: None,
            held: Vec::new(),
            last: false,
            frame: Vec::new(),
        };
        Ok((publisher, frame))
    }

    /// Let messages wait this long before they go into a checkpoint, or until half of the window is used. Each checkpoint
    /// costs a signature and its bytes, so on a slow line it can be better to have fewer. The default is not to wait.
    #[must_use]
    pub fn with_patience(self, patience: Duration) -> Self {
        Publisher { patience, ..self }
    }

    /// The stream itself.
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// Send a message. With [`Refusal::CheckpointDue`], too many messages wait for a signature: see
    /// [`wait`](Publisher::wait).
    ///
    /// A signer that fails does not stop the messages as long as there is room. [`poll`](Publisher::poll) says that it
    /// failed.
    pub fn send(&mut self, message: &[u8], emit: Emit<'_>) -> Result<(), Refusal> {
        self.collect(false, emit).or_else(|e| if self.source.room() == Some(0) { Err(e) } else { Ok(()) })?;
        if self.holds {
            self.source.add(message)?;
            self.held.push(message.to_vec());
        } else {
            let n = message.len() + self.source.overhead();
            if self.frame.len() < n {
                self.frame.resize(n, 0);
            }
            self.source.data(message, &mut self.frame[..n])?;
            emit(&self.frame[..n]);
        }
        self.submit_if_due()
    }

    /// Send a checkpoint if its signature is there, and ask for the next one. Call this from time to time when no messages
    /// are sent.
    pub fn poll(&mut self, emit: Emit<'_>) -> Result<(), Refusal> {
        self.collect(false, emit)?;
        self.submit_if_due()
    }

    /// Wait for the next signature, and send its checkpoint. Then there is room again.
    pub fn wait(&mut self, emit: Emit<'_>) -> Result<(), Refusal> {
        if self.signing.is_none() && self.source.waiting() > 0 {
            self.submit(false)?;
        }
        self.collect(true, emit)?;
        self.submit_if_due()
    }

    /// Send what is left, and say that nothing follows. If this fails because the signer does, it can be tried again.
    pub fn finish(&mut self, emit: Emit<'_>) -> Result<(), Refusal> {
        if self.window == 0 {
            self.frame.resize(self.source.overhead().max(self.frame.len()), 0);
            let n = self.source.end(&mut self.frame)?;
            emit(&self.frame[..n]);
            return Ok(());
        }
        self.collect(true, emit)?;
        if !self.last {
            self.submit(true)?;
            self.last = true;
        }
        self.collect(true, emit)
    }

    /// Ask for a signature for everything that waits.
    fn submit(&mut self, last: bool) -> Result<(), Refusal> {
        let batch = self.source.cut(last)?;
        let proof = self.signer.submit(&batch.statement());
        self.signing = Some(Signing { batch, proof, held: mem::take(&mut self.held) });
        self.since = None;
        Ok(())
    }

    fn submit_if_due(&mut self) -> Result<(), Refusal> {
        if self.window == 0 || self.signing.is_some() || self.source.waiting() == 0 {
            return Ok(());
        }
        if !self.patience.is_zero() && self.source.room().is_some_and(|room| room > self.window / 2) {
            let now = Instant::now();
            if now.duration_since(*self.since.get_or_insert(now)) < self.patience {
                return Ok(());
            }
        }
        self.submit(false)
    }

    /// Send the checkpoint whose signature was asked for, if there is one.
    fn collect(&mut self, wait: bool, emit: Emit<'_>) -> Result<(), Refusal> {
        let Some(Signing { batch, mut proof, held }) = self.signing.take() else { return Ok(()) };
        let result = if wait { Some(proof.wait_again()) } else { proof.take() };
        let Some(result) = result else {
            self.signing = Some(Signing { batch, proof, held });
            return Ok(());
        };
        // A proof that no reader would accept is as good as none.
        let frame = match result.and_then(|p| self.source.checkpoint(&self.place.world(), &batch, &p)) {
            Ok(frame) => frame,
            Err(e) => {
                // The batch stays as it is. Ask again, so that the stream goes on when the signer is back.
                let proof = self.signer.submit(&batch.statement());
                self.signing = Some(Signing { batch, proof, held });
                return Err(e);
            }
        };
        emit(&frame);
        for (i, m) in held.iter().enumerate() {
            self.frame.resize((m.len() + batch.overhead()).max(self.frame.len()), 0);
            let n = batch.data(batch.first() + i as u64, m, &mut self.frame)?;
            emit(&self.frame[..n]);
        }
        Ok(())
    }
}
