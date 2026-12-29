use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, OnceLock, PoisonError, mpsc},
    thread,
};

use hapteron::Refusal;

use crate::{Ticket, process::PerProcess, promise};

type Work = Box<dyn FnOnce() + Send>;

/// Threads for expensive work. They start with the first work, and end when the last copy of the pool is dropped and the
/// work is done.
#[derive(Clone)]
pub struct Pool {
    threads: usize,
    queue: Arc<PerProcess<OnceLock<mpsc::Sender<Work>>>>,
}

impl Pool {
    /// With 0 threads, work is done at once by whoever asks for it.
    pub fn new(threads: usize) -> Self {
        Pool { threads, queue: Arc::default() }
    }

    fn start(&self) -> mpsc::Sender<Work> {
        let (send, receive) = mpsc::channel::<Work>();
        let receive = Arc::new(Mutex::new(receive));
        for i in 0..self.threads {
            let receive = receive.clone();
            let run = move || {
                loop {
                    let next = receive.lock().unwrap_or_else(PoisonError::into_inner).recv();
                    let Ok(work) = next else { return };
                    // Work that panics loses its promise, so whoever waits for it hears about it.
                    let _ = catch_unwind(AssertUnwindSafe(work));
                }
            };
            thread::Builder::new().name(format!("hapteron-{i}")).spawn(run).expect("a thread");
        }
        send
    }

    /// Have something done.
    pub fn run<T: Send + 'static>(&self, work: impl FnOnce() -> Result<T, Refusal> + Send + 'static) -> Ticket<T> {
        if self.threads == 0 {
            return Ticket::ready(work());
        }
        let (p, t) = promise();
        let _ = self.queue.get().get_or_init(|| self.start()).send(Box::new(move || p.set(work())));
        t
    }
}
