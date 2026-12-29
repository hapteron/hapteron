use hapteron::{Hash, Hashing};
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
    fn start(&self) -> Box<dyn Hashing> {
        match self {
            Sha::S256 => Box::new(Pieces(Sha256::new())),
            Sha::S384 => Box::new(Pieces(Sha384::new())),
            Sha::S512 => Box::new(Pieces(Sha512::new())),
        }
    }
}

struct Pieces<D>(D);

impl<D: Digest + Send> Hashing for Pieces<D> {
    fn add(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }
    fn finish(self: Box<Self>, out: &mut [u8]) {
        out.copy_from_slice(&self.0.finalize());
    }
}
