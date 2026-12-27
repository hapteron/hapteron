use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{Arc, Mutex, PoisonError, mpsc},
    thread,
};

use hapteron::Refusal;

use crate::{Ticket, promise};

type Work = Box<dyn FnOnce() + Send>;

/// Threads for expensive work. They end when the last copy of the pool is dropped and the work is done.
#[derive(Clone)]
pub struct Pool(Option<mpsc::Sender<Work>>);

impl Pool {
    /// With 0 threads, work is done at once by whoever asks for it.
    pub fn new(threads: usize) -> Self {
        if threads == 0 {
            return Pool(None);
        }
        let (send, receive) = mpsc::channel::<Work>();
        let receive = Arc::new(Mutex::new(receive));
        for i in 0..threads {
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
        Pool(Some(send))
    }

    /// Have something done.
    pub fn run<T: Send + 'static>(&self, work: impl FnOnce() -> Result<T, Refusal> + Send + 'static) -> Ticket<T> {
        let Some(queue) = &self.0 else { return Ticket::ready(work()) };
        let (p, t) = promise();
        let _ = queue.send(Box::new(move || p.set(work())));
        t
    }
}
