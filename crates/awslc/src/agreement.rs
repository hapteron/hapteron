use aws_lc_rs::{
    agreement::{PrivateKey, UnparsedPublicKey, X25519, agree},
    digest::{SHA3_256, digest},
    encoding::{AsBigEndian, Curve25519SeedBin},
    kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey},
};
use hapteron::{Agreement, Secret};

/// ML-KEM, FIPS 203.
#[derive(Clone, Copy, Debug)]
pub enum MlKem {
    /// Security category 3.
    K768,
    /// Security category 5.
    K1024,
}

impl MlKem {
    fn algorithm(self) -> &'static kem::Algorithm {
        match self {
            MlKem::K768 => &kem::ML_KEM_768,
            MlKem::K1024 => &kem::ML_KEM_1024,
        }
    }
}

fn secret(b: &[u8]) -> Secret {
    b.to_vec().into()
}

impl Agreement for MlKem {
    fn invite(&self) -> Option<(Secret, Vec<u8>)> {
        let private = DecapsulationKey::generate(self.algorithm()).ok()?;
        let share = private.encapsulation_key().ok()?.key_bytes().ok()?.as_ref().to_vec();
        Some((secret(private.key_bytes().ok()?.as_ref()), share))
    }
    fn accept(&self, share: &[u8]) -> Option<(Secret, Vec<u8>)> {
        let (reply, shared) = EncapsulationKey::new(self.algorithm(), share).ok()?.encapsulate().ok()?;
        Some((secret(shared.as_ref()), reply.as_ref().to_vec()))
    }
    fn finish(&self, private: &[u8], reply: &[u8]) -> Option<Secret> {
        let private = DecapsulationKey::new(self.algorithm(), private).ok()?;
        Some(secret(private.decapsulate(Ciphertext::from(reply)).ok()?.as_ref()))
    }
}

/// X25519 and ML-KEM-768 together: safe as long as one of them is. This is X-Wing, draft-connolly-cfrg-xwing-kem.
pub struct XWing;

const SHARE: usize = 1184;
const REPLY: usize = 1088;

fn x25519(private: &PrivateKey, public: &[u8]) -> Option<[u8; 32]> {
    agree(private, UnparsedPublicKey::new(&X25519, public), (), |s| s.try_into().map_err(|_| ())).ok()
}

fn combine(kem: &[u8], x: &[u8; 32], reply: &[u8], share: &[u8]) -> Secret {
    let all = Secret::new([kem, x, reply, share, b"\\.//^\\"].concat());
    secret(digest(&SHA3_256, &all).as_ref())
}

impl Agreement for XWing {
    /// The private state is the private key of X25519, then the one of ML-KEM.
    fn invite(&self) -> Option<(Secret, Vec<u8>)> {
        let (kem_private, mut share) = MlKem::K768.invite()?;
        let x = PrivateKey::generate(&X25519).ok()?;
        share.extend_from_slice(x.compute_public_key().ok()?.as_ref());
        let x: Curve25519SeedBin<'static> = x.as_be_bytes().ok()?;
        Some((Secret::new([x.as_ref(), &kem_private].concat()), share))
    }
    fn accept(&self, share: &[u8]) -> Option<(Secret, Vec<u8>)> {
        let (kem_share, x_share) = share.split_at_checked(SHARE)?;
        let (kem_secret, mut reply) = MlKem::K768.accept(kem_share)?;
        let x = PrivateKey::generate(&X25519).ok()?;
        let x_reply = x.compute_public_key().ok()?;
        reply.extend_from_slice(x_reply.as_ref());
        Some((combine(&kem_secret, &x25519(&x, x_share)?, x_reply.as_ref(), x_share), reply))
    }
    fn finish(&self, private: &[u8], reply: &[u8]) -> Option<Secret> {
        let (x, kem_private) = private.split_at_checked(32)?;
        let (kem_reply, x_reply) = reply.split_at_checked(REPLY)?;
        let x = PrivateKey::from_private_key(&X25519, x).ok()?;
        let kem_secret = MlKem::K768.finish(kem_private, kem_reply)?;
        Some(combine(&kem_secret, &x25519(&x, x_reply)?, x_reply, x.compute_public_key().ok()?.as_ref()))
    }
}
