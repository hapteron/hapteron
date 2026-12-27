use alloc::vec::Vec;
use core::{fmt, ops::Deref};

use crate::Refusal;

/// The part of a byte string that has not been read yet.
#[derive(Clone, Copy)]
pub struct Cut<'a>(&'a [u8]);

impl<'a> Cut<'a> {
    /// Read from the beginning of `b`.
    pub fn new(b: &'a [u8]) -> Self {
        Cut(b)
    }

    /// The next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Refusal> {
        let (a, rest) = self.0.split_at_checked(n).ok_or(Refusal::Malformed)?;
        self.0 = rest;
        Ok(a)
    }

    /// A number of `n` bytes, at most 8, most significant first.
    pub fn number(&mut self, n: usize) -> Result<u64, Refusal> {
        Ok(self.take(n)?.iter().fold(0, |x, b| x << 8 | u64::from(*b)))
    }

    /// A part with its length in front, in three bytes.
    pub fn sized(&mut self) -> Result<&'a [u8], Refusal> {
        let n = self.number(3)?;
        self.take(n as usize)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    /// Nothing may be left.
    pub fn end(&self) -> Result<(), Refusal> {
        if self.0.is_empty() { Ok(()) } else { Err(Refusal::Malformed) }
    }
}

pub(crate) fn put_sized(out: &mut Vec<u8>, b: &[u8]) -> Result<(), Refusal> {
    if b.len() >= 1 << 24 {
        return Err(Refusal::TooLong);
    }
    out.extend_from_slice(&(b.len() as u32).to_be_bytes()[1..]);
    out.extend_from_slice(b);
    Ok(())
}

/// The result of a hash function, at most 64 bytes.
#[derive(Clone, Copy)]
pub struct Digest {
    len: u8,
    bytes: [u8; 64],
}

impl Digest {
    /// From the bytes of a hash.
    pub fn new(b: &[u8]) -> Result<Self, Refusal> {
        if b.len() > 64 {
            return Err(Refusal::TooLong);
        }
        let mut bytes = [0; 64];
        bytes[..b.len()].copy_from_slice(b);
        Ok(Digest { len: b.len() as u8, bytes })
    }

    pub(crate) fn fill(len: usize, f: impl FnOnce(&mut [u8])) -> Self {
        let mut bytes = [0; 64];
        let len = len.min(64);
        f(&mut bytes[..len]);
        Digest { len: len as u8, bytes }
    }
}

impl Deref for Digest {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl PartialEq for Digest {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Eq for Digest {}

impl PartialOrd for Digest {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Digest {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        (**self).cmp(&**other)
    }
}

impl core::hash::Hash for Digest {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        (**self).hash(state);
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

/// Bytes that are overwritten when they are no longer needed, and never printed.
///
/// The overwriting is an ordinary write that the compiler is asked to keep. It does not reach copies that a module or
/// the operating system made.
#[derive(Clone)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Take over these bytes.
    pub fn new(b: Vec<u8>) -> Self {
        Secret(b)
    }
}

impl From<Vec<u8>> for Secret {
    fn from(b: Vec<u8>) -> Self {
        Secret(b)
    }
}

impl Deref for Secret {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
        core::hint::black_box(&self.0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret")
    }
}
