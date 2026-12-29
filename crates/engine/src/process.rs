use std::{
    mem, process,
    sync::{Arc, OnceLock},
};

/// A value that every process has for itself.
///
/// After `fork`, the child has a copy of the memory of its parent, but none of its threads. What they had locked stays
/// locked in the copy, and a connection belongs to both processes. So the child does not touch the value of its parent,
/// not even to drop it, and gets a new one.
pub(crate) struct PerProcess<T>(OnceLock<Box<Slot<T>>>);

struct Slot<T> {
    process: u32,
    value: Arc<T>,
    /// The value of a child, in the memory of that child.
    next: PerProcess<T>,
}

impl<T> Default for PerProcess<T> {
    fn default() -> Self {
        PerProcess(OnceLock::new())
    }
}

impl<T: Default> PerProcess<T> {
    /// The value of this process.
    pub fn get(&self) -> &T {
        let process = process::id();
        let mut last = self;
        while let Some(slot) = last.0.get() {
            // Only the last one can be from this process. One before it is from a parent, even if that had the same number.
            if slot.process == process && slot.next.0.get().is_none() {
                return &slot.value;
            }
            last = &slot.next;
        }
        let new = || Box::new(Slot { process, value: Arc::default(), next: PerProcess::default() });
        &last.0.get_or_init(new).value
    }
}

impl<T> Drop for Slot<T> {
    fn drop(&mut self) {
        if self.process != process::id() {
            mem::forget(self.value.clone()); // so that the last reference never goes
        }
    }
}
