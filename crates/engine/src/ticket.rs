use std::{
    pin::Pin,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

use hapteron::Refusal;

struct State<T> {
    result: Option<Result<T, Refusal>>,
    waker: Option<Waker>,
}

struct Slot<T> {
    state: Mutex<State<T>>,
    done: Condvar,
}

impl<T> Slot<T> {
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set(&self, result: Result<T, Refusal>) {
        let mut s = self.lock();
        if s.result.is_none() {
            s.result = Some(result);
            self.done.notify_all();
            if let Some(w) = s.waker.take() {
                w.wake();
            }
        }
    }
}

/// A result that is still to come. Wait for it, ask for it now and then, or `await` it in any async runtime.
pub struct Ticket<T>(Arc<Slot<T>>);

/// The other side of a [`Ticket`]. If it is dropped without a result, the ticket says [`Refusal::Gone`].
pub struct Promise<T>(Arc<Slot<T>>);

/// Both sides.
pub fn promise<T>() -> (Promise<T>, Ticket<T>) {
    let slot = Arc::new(Slot { state: Mutex::new(State { result: None, waker: None }), done: Condvar::new() });
    (Promise(slot.clone()), Ticket(slot))
}

impl<T> Promise<T> {
    /// Hand over the result.
    pub fn set(self, result: Result<T, Refusal>) {
        self.0.set(result);
    }
}

impl<T> Drop for Promise<T> {
    fn drop(&mut self) {
        self.0.set(Err(Refusal::Gone));
    }
}

impl<T> Ticket<T> {
    /// A result that is there already.
    pub fn ready(result: Result<T, Refusal>) -> Self {
        let (p, t) = promise();
        p.set(result);
        t
    }

    /// Wait until the result is there.
    pub fn wait(mut self) -> Result<T, Refusal> {
        self.wait_again()
    }

    /// The same, but the ticket stays. A result is handed out once, so do not call this after one was there.
    pub(crate) fn wait_again(&mut self) -> Result<T, Refusal> {
        let mut s = self.0.lock();
        loop {
            if let Some(r) = s.result.take() {
                return r;
            }
            s = self.0.done.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The result if it is there. It is handed out once.
    pub fn take(&mut self) -> Option<Result<T, Refusal>> {
        self.0.lock().result.take()
    }
}

impl<T> Future for Ticket<T> {
    type Output = Result<T, Refusal>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut s = self.0.lock();
        if let Some(r) = s.result.take() {
            return Poll::Ready(r);
        }
        s.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}
