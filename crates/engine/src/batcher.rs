use std::{
    mem,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread::{self, JoinHandle},
};

use hapteron::{Domain, Kind, Refusal, Signer, Statement, prove_all};

use crate::{Promise, Ticket, promise};

/// Something that signs without making anybody wait: a [`Batcher`], or a [`Remote`](crate::Remote) one.
pub trait SignLater: Send + Sync {
    /// The authority that the proofs are for.
    fn authority(&self) -> &[u8];
    /// Ask for a proof of a statement.
    fn submit(&self, kind: Kind, content: Vec<u8>) -> Ticket<Vec<u8>>;
}

struct Job {
    kind: Kind,
    content: Vec<u8>,
    proof: Promise<Vec<u8>>,
}

#[derive(Default)]
struct Queue {
    jobs: Vec<Job>,
    closed: bool,
}

struct Shared {
    domain: Domain,
    signer: Box<dyn Signer>,
    queue: Mutex<Queue>,
    more: Condvar,
    most: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sign(&self, jobs: Vec<Job>) {
        let statements: Vec<Statement<'_>> = jobs.iter().map(|j| self.domain.statement(j.kind, &j.content)).collect();
        let proofs: Vec<_> = match prove_all(&self.domain, &*self.signer, &statements) {
            Ok(proofs) => proofs.into_iter().map(Ok).collect(),
            // A signer that is limited to some kind of statement does not sign lists. Then each one needs a signature.
            Err(_) if jobs.len() > 1 => statements.iter().map(|s| self.signer.prove(s)).collect(),
            Err(e) => vec![Err(e)],
        };
        jobs.into_iter().zip(proofs).for_each(|(j, p)| j.proof.set(p));
    }
}

/// Signs everything that waits with one signature.
///
/// Any number of threads can ask for proofs. While one signature is being made, further statements gather, and the next
/// signature covers all of them. With one statement at a time this is an ordinary signer.
///
/// It is a [`Signer`] itself, so it fits wherever one is needed: `prove` then waits for the result.
pub struct Batcher {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Batcher {
    /// Sign in a thread of its own. At most `most` statements may wait. If there are more, they are refused with
    /// [`Refusal::Busy`].
    pub fn new(domain: Domain, signer: impl Signer + 'static, most: usize) -> Self {
        let mut b = Self::manual(domain, signer, most);
        let shared = b.shared.clone();
        let run = move || {
            loop {
                let mut q = shared.lock();
                while q.jobs.is_empty() && !q.closed {
                    q = shared.more.wait(q).unwrap_or_else(PoisonError::into_inner);
                }
                let jobs = mem::take(&mut q.jobs);
                drop(q);
                if jobs.is_empty() {
                    return;
                }
                shared.sign(jobs);
            }
        };
        b.thread = Some(thread::Builder::new().name("hapteron-signer".into()).spawn(run).expect("a thread"));
        b
    }

    /// Without a thread: somebody has to call [`poll`](Batcher::poll).
    pub fn manual(domain: Domain, signer: impl Signer + 'static, most: usize) -> Self {
        let shared = Shared {
            domain,
            signer: Box::new(signer),
            queue: Mutex::default(),
            more: Condvar::new(),
            most: most.max(1),
        };
        Batcher { shared: Arc::new(shared), thread: None }
    }

    /// Sign everything that waits, and say how many statements that were.
    pub fn poll(&self) -> usize {
        let jobs = mem::take(&mut self.shared.lock().jobs);
        let n = jobs.len();
        if n > 0 {
            self.shared.sign(jobs);
        }
        n
    }

    /// Where the statements count.
    pub fn domain(&self) -> &Domain {
        &self.shared.domain
    }
}

impl SignLater for Batcher {
    fn authority(&self) -> &[u8] {
        self.shared.signer.authority()
    }

    fn submit(&self, kind: Kind, content: Vec<u8>) -> Ticket<Vec<u8>> {
        let (proof, ticket) = promise();
        let mut q = self.shared.lock();
        if q.jobs.len() >= self.shared.most {
            return Ticket::ready(Err(Refusal::Busy));
        }
        q.jobs.push(Job { kind, content, proof });
        drop(q);
        self.shared.more.notify_one();
        ticket
    }
}

impl Signer for Batcher {
    fn authority(&self) -> &[u8] {
        SignLater::authority(self)
    }

    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        let ticket = self.submit(statement.kind, statement.content.to_vec());
        if self.thread.is_none() {
            self.poll();
        }
        ticket.wait()
    }
}

impl Drop for Batcher {
    fn drop(&mut self) {
        self.shared.lock().closed = true;
        self.shared.more.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}
