//! What the tests share.

use hapteron::*;

/// A domain with SHA-256.
pub fn domain(modules: &Modules) -> Domain {
    modules.domain(Id::Number(numbers::SHA_256), b"tests").expect("a domain")
}

/// A new key from AWS-LC.
pub fn key(id: i32) -> Native {
    hapteron_awslc::new_key(id).expect("a key")
}

/// Terms that suit most tests.
pub fn terms(order: Order, window: u32) -> Terms<'static> {
    Terms { order, window, ..Terms::until(1000, hapteron_awslc::random()) }
}

/// A small generator of numbers that are good enough for tests, and the same every time.
pub struct Dice(u64);

impl Dice {
    /// The seed must not be 0.
    pub fn new(seed: u64) -> Self {
        Dice(seed)
    }

    /// Below `n`.
    pub fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }

    /// Up to `most` bytes.
    pub fn bytes(&mut self, most: usize) -> Vec<u8> {
        (0..self.below(most + 1)).map(|_| self.below(256) as u8).collect()
    }
}
