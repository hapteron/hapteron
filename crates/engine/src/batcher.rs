use std::{
    collections::VecDeque,
    mem,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError},
    thread::{self, JoinHandle},
};

use hapteron::{Digest, Domain, Kind, Refusal, Signer, Statement, prove_all};

use crate::{Promise, Ticket, process::PerProcess, promise};

/// Something that signs without making anybody wait: a [`Batcher`], or a [`Remote`](crate::Remote) one.
pub trait SignLater: Send + Sync {
    /// The authority that the proofs are for.
    fn authority(&self) -> &[u8];
    /// Ask for a proof of a statement. If the statement is from another domain than the one that this signs for, the
    /// result is [`Refusal::OtherPlace`].
    fn submit(&self, statement: &Statement<'_>) -> Ticket<Vec<u8>>;
}

struct Job {
    kind: Kind,
    content: Vec<u8>,
    digest: Digest,
    proof: Promise<Vec<u8>>,
    /// Which one it was, counted from 0.
    number: u64,
}

impl Job {
    fn statement(&self) -> Statement<'_> {
        Statement { kind: self.kind, content: &self.content, digest: self.digest }
    }
}

#[derive(Default)]
struct Queue {
    /// These can share a signature.
    together: Vec<Job>,
    /// Each of these needs one of its own.
    alone: VecDeque<Job>,
    count: u64,
    closed: bool,
}

impl Queue {
    /// What the next signature is for: everything that can share it, or one job that cannot. The oldest one decides.
    fn next(&mut self) -> Vec<Job> {
        let older = |a: &Job| self.together.first().is_none_or(|t| a.number < t.number);
        if self.alone.front().is_some_and(older) {
            return self.alone.pop_front().into_iter().collect();
        }
        mem::take(&mut self.together)
    }
}

#[derive(Default)]
struct Waiting {
    queue: Mutex<Queue>,
    more: Condvar,
}

impl Waiting {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What waits in one process, and its threads.
#[derive(Default)]
struct Local {
    waiting: Arc<Waiting>,
    threads: OnceLock<Vec<JoinHandle<()>>>,
}

impl Drop for Local {
    fn drop(&mut self) {
        self.waiting.lock().closed = true;
        self.waiting.more.notify_all();
        self.threads.take().into_iter().flatten().for_each(|t| drop(t.join()));
    }
}

struct Signing {
    domain: Domain,
    signer: Box<dyn Signer>,
    most: usize,
}

impl Signing {
    /// Sign some jobs, and say how many of them are done.
    fn sign(&self, jobs: Vec<Job>, waiting: &Waiting) -> usize {
        let statements: Vec<Statement<'_>> = jobs.iter().map(Job::statement).collect();
        // If a signer that panics ended the thread, everybody after it would wait for ever.
        let proofs = catch_unwind(AssertUnwindSafe(|| prove_all(&self.domain, &*self.signer, &statements)));
        let count = jobs.len();
        match proofs.unwrap_or(Err(Refusal::NotSigned)) {
            Ok(proofs) => jobs.into_iter().zip(proofs).for_each(|(j, p)| j.proof.set(Ok(p))),
            // A signer that is limited to some kind of statement does not sign lists. Then each one needs a signature.
            Err(_) if count > 1 => {
                waiting.lock().alone.extend(jobs);
                waiting.more.notify_all();
                return 0;
            }
            Err(e) => jobs.into_iter().for_each(|j| j.proof.set(Err(e))),
        }
        count
    }

    /// Sign whatever waits, until the queue is closed and empty.
    fn run(&self, waiting: &Waiting) {
        loop {
            let mut queue = waiting.lock();
            let jobs = loop {
                let jobs = queue.next();
                if !jobs.is_empty() {
                    break jobs;
                }
                if queue.closed {
                    return;
                }
                queue = waiting.more.wait(queue).unwrap_or_else(PoisonError::into_inner);
            };
            drop(queue);
            self.sign(jobs, waiting);
        }
    }
}

/// Signs everything that waits with one signature.
///
/// Any number of threads can ask for proofs. While one signature is being made, further statements gather, and the next
/// signature covers all of them. With one statement at a time this is an ordinary signer.
///
/// It is a [`Signer`] itself, so it fits wherever one is needed: `prove` then waits for the result.
pub struct Batcher {
    signing: Arc<Signing>,
    threads: usize,
    local: PerProcess<Local>,
}

impl Batcher {
    /// Sign in a thread of its own, which starts with the first statement. At most `most` statements may wait. If there
    /// are more, they are refused with [`Refusal::Busy`].
    pub fn new(domain: Domain, signer: impl Signer + 'static, most: usize) -> Self {
        Self::manual(domain, signer, most).with_threads(1)
    }

    /// Without a thread: somebody has to call [`poll`](Batcher::poll).
    pub fn manual(domain: Domain, signer: impl Signer + 'static, most: usize) -> Self {
        let signing = Signing { domain, signer: Box::new(signer), most: most.max(1) };
        Batcher { signing: Arc::new(signing), threads: 0, local: PerProcess::default() }
    }

    /// Make so many signatures at the same time. This helps if they take long, or if many statements need one of their own.
    #[must_use]
    pub fn with_threads(self, threads: usize) -> Self {
        Batcher { threads, ..self }
    }

    /// Ask for a proof that is a signature of its own and not a list, for verifiers that do not read lists.
    pub fn submit_alone(&self, statement: &Statement<'_>) -> Ticket<Vec<u8>> {
        self.ask(statement, true)
    }

    fn ask(&self, s: &Statement<'_>, alone: bool) -> Ticket<Vec<u8>> {
        if self.signing.domain.statement(s.kind, s.content).digest != s.digest {
            return Ticket::ready(Err(Refusal::OtherPlace));
        }
        let (local, (proof, ticket)) = (self.local.get(), promise());
        let mut job = Job { kind: s.kind, content: s.content.to_vec(), digest: s.digest, proof, number: 0 };
        let mut queue = local.waiting.lock();
        if queue.together.len() + queue.alone.len() >= self.signing.most {
            return Ticket::ready(Err(Refusal::Busy));
        }
        job.number = queue.count;
        queue.count += 1;
        if alone {
            queue.alone.push_back(job)
        } else {
            queue.together.push(job)
        }
        drop(queue);
        local.waiting.more.notify_one();
        local.threads.get_or_init(|| (0..self.threads).map(|_| self.start(local)).collect());
        ticket
    }

    fn start(&self, local: &Local) -> JoinHandle<()> {
        let (signing, waiting) = (self.signing.clone(), local.waiting.clone());
        let run = move || signing.run(&waiting);
        thread::Builder::new().name("hapteron-signer".into()).spawn(run).expect("a thread")
    }

    /// Sign everything that waits, and say how many statements that were.
    pub fn poll(&self) -> usize {
        let waiting = &self.local.get().waiting;
        let next = || Some(waiting.lock().next()).filter(|jobs| !jobs.is_empty());
        std::iter::from_fn(next).map(|jobs| self.signing.sign(jobs, waiting)).sum()
    }

    /// Where the statements count.
    pub fn domain(&self) -> &Domain {
        &self.signing.domain
    }
}

impl SignLater for Batcher {
    fn authority(&self) -> &[u8] {
        self.signing.signer.authority()
    }

    fn submit(&self, statement: &Statement<'_>) -> Ticket<Vec<u8>> {
        self.ask(statement, false)
    }
}

impl Signer for Batcher {
    fn authority(&self) -> &[u8] {
        SignLater::authority(self)
    }

    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        let ticket = self.submit(statement);
        if self.threads == 0 {
            self.poll();
        }
        ticket.wait()
    }
}
