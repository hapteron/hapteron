use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, PoisonError},
};

use hapteron::{Digest, Hash, Key};

use crate::Counter;

/// A signature algorithm that remembers which signatures were valid.
///
/// When every request carries the same grant, its signature has to be checked once and not every time. What is remembered
/// is a hash of the key, the message and the signature together. Signatures that are not valid are never remembered.
pub struct Cached {
    inner: Arc<dyn Key>,
    hash: Arc<dyn Hash>,
    seen: Mutex<(HashSet<Digest>, VecDeque<Digest>)>,
    most: usize,
    hits: Counter,
}

impl Cached {
    /// Remember the `most` newest signatures. `hits` counts how often that helped.
    pub fn new(inner: Arc<dyn Key>, hash: Arc<dyn Hash>, most: usize, hits: Counter) -> Self {
        Cached { inner, hash, seen: Mutex::default(), most: most.max(1), hits }
    }
}

impl Key for Cached {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        let mut d = [0; 64];
        let d = &mut d[..self.hash.width()];
        let lengths = [params.len() as u64, message.len() as u64].map(u64::to_be_bytes);
        self.hash.run(&[&lengths[0], &lengths[1], params, message, witness], d);
        let Ok(name) = Digest::new(d) else { return self.inner.check(params, message, witness) };
        if self.seen.lock().unwrap_or_else(PoisonError::into_inner).0.contains(&name) {
            self.hits.add(1);
            return true;
        }
        // The check itself happens without the lock, so that others can go on.
        let fine = self.inner.check(params, message, witness);
        if fine {
            let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.0.insert(name) {
                seen.1.push_back(name);
                if seen.1.len() > self.most {
                    let oldest = seen.1.pop_front().expect("there is one");
                    seen.0.remove(&oldest);
                }
            }
        }
        fine
    }
}
