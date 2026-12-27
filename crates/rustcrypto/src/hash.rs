use hapteron::Hash;
use sha2::{Digest, Sha256, Sha384, Sha512};

/// SHA-2.
#[derive(Clone, Copy, Debug)]
pub enum Sha {
    /// 32 bytes.
    S256,
    /// 48 bytes.
    S384,
    /// 64 bytes.
    S512,
}

fn run<D: Digest>(parts: &[&[u8]], out: &mut [u8]) {
    let mut d = D::new();
    parts.iter().for_each(|p| d.update(p));
    out.copy_from_slice(&d.finalize());
}

impl Hash for Sha {
    fn width(&self) -> usize {
        match self {
            Sha::S256 => 32,
            Sha::S384 => 48,
            Sha::S512 => 64,
        }
    }
    fn run(&self, parts: &[&[u8]], out: &mut [u8]) {
        match self {
            Sha::S256 => run::<Sha256>(parts, out),
            Sha::S384 => run::<Sha384>(parts, out),
            Sha::S512 => run::<Sha512>(parts, out),
        }
    }
}
