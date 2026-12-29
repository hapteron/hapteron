use aws_lc_rs::digest::{Algorithm, Context, SHA256, SHA384, SHA512, digest};
use hapteron::{Hash, Hashing};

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

impl Sha {
    fn algorithm(self) -> &'static Algorithm {
        match self {
            Sha::S256 => &SHA256,
            Sha::S384 => &SHA384,
            Sha::S512 => &SHA512,
        }
    }
}

impl Hash for Sha {
    fn width(&self) -> usize {
        self.algorithm().output_len()
    }

    fn run(&self, parts: &[&[u8]], out: &mut [u8]) {
        // A context has to be allocated. For short inputs it is much faster to join the parts first.
        let mut joined = [0; 256];
        let mut n = 0;
        for p in parts {
            if let Some(room) = joined.get_mut(n..n + p.len()) {
                room.copy_from_slice(p);
            }
            n += p.len();
        }
        let d = match joined.get(..n) {
            Some(all) => digest(self.algorithm(), all),
            None => {
                let mut c = Context::new(self.algorithm());
                parts.iter().for_each(|p| c.update(p));
                c.finish()
            }
        };
        out.copy_from_slice(d.as_ref());
    }

    fn start(&self) -> Box<dyn Hashing> {
        Box::new(Pieces(Context::new(self.algorithm())))
    }
}

struct Pieces(Context);

impl Hashing for Pieces {
    fn add(&mut self, piece: &[u8]) {
        self.0.update(piece);
    }
    fn finish(self: Box<Self>, out: &mut [u8]) {
        out.copy_from_slice(self.0.finish().as_ref());
    }
}
