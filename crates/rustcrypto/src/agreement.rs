use hapteron::{Agreement, Secret};
use ml_kem::{
    Decapsulate, Encapsulate, FromSeed, Kem, KeyExport, MlKem768, MlKem1024, TryKeyInit, array::typenum::U64,
};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{PublicKey, StaticSecret};

/// ML-KEM, FIPS 203.
#[derive(Clone, Copy, Debug)]
pub enum MlKem {
    /// Security category 3.
    K768,
    /// Security category 5.
    K1024,
}

fn secret(b: &[u8]) -> Secret {
    b.to_vec().into()
}

/// The private state is the seed of 64 bytes.
fn invite<K: FromSeed<SeedSize = U64>>() -> (Secret, Vec<u8>) {
    let seed = crate::random::<64>();
    let (_, public) = K::from_seed(&seed.into());
    (secret(&seed), public.to_bytes().to_vec())
}

fn accept<K: Kem>(share: &[u8]) -> Option<(Secret, Vec<u8>)> {
    let (reply, shared) = K::EncapsulationKey::new_from_slice(share).ok()?.encapsulate();
    Some((secret(&shared), reply.to_vec()))
}

fn finish<K: FromSeed<SeedSize = U64>>(private: &[u8], reply: &[u8]) -> Option<Secret>
where
    K::DecapsulationKey: Decapsulate,
{
    let (key, _) = K::from_seed(private.try_into().ok()?);
    Some(secret(&key.decapsulate(reply.try_into().ok()?)))
}

impl Agreement for MlKem {
    fn invite(&self) -> Option<(Secret, Vec<u8>)> {
        Some(match self {
            MlKem::K768 => invite::<MlKem768>(),
            MlKem::K1024 => invite::<MlKem1024>(),
        })
    }
    fn accept(&self, share: &[u8]) -> Option<(Secret, Vec<u8>)> {
        match self {
            MlKem::K768 => accept::<MlKem768>(share),
            MlKem::K1024 => accept::<MlKem1024>(share),
        }
    }
    fn finish(&self, private: &[u8], reply: &[u8]) -> Option<Secret> {
        match self {
            MlKem::K768 => finish::<MlKem768>(private, reply),
            MlKem::K1024 => finish::<MlKem1024>(private, reply),
        }
    }
}

/// X25519 and ML-KEM-768 together: safe as long as one of them is. This is X-Wing, draft-connolly-cfrg-xwing-kem.
pub struct XWing;

const SHARE: usize = 1184;
const REPLY: usize = 1088;

fn x25519(private: &StaticSecret, public: &[u8]) -> Option<[u8; 32]> {
    let shared = private.diffie_hellman(&PublicKey::from(<[u8; 32]>::try_from(public).ok()?));
    shared.was_contributory().then(|| shared.to_bytes())
}

fn combine(kem: &[u8], x: &[u8; 32], reply: &[u8], share: &[u8]) -> Secret {
    let parts = [kem, x, reply, share, b"\\.//^\\"];
    secret(&parts.iter().fold(Sha3_256::new(), |h, p| h.chain_update(p)).finalize())
}

impl Agreement for XWing {
    /// The private state is the private key of X25519, then the one of ML-KEM.
    fn invite(&self) -> Option<(Secret, Vec<u8>)> {
        let (kem_private, mut share) = MlKem::K768.invite()?;
        let x = StaticSecret::from(crate::random::<32>());
        share.extend_from_slice(PublicKey::from(&x).as_bytes());
        Some((Secret::new([x.as_bytes(), &*kem_private].concat()), share))
    }
    fn accept(&self, share: &[u8]) -> Option<(Secret, Vec<u8>)> {
        let (kem_share, x_share) = share.split_at_checked(SHARE)?;
        let (kem_secret, mut reply) = MlKem::K768.accept(kem_share)?;
        let x = StaticSecret::from(crate::random::<32>());
        let x_reply = PublicKey::from(&x);
        reply.extend_from_slice(x_reply.as_bytes());
        Some((combine(&kem_secret, &x25519(&x, x_share)?, x_reply.as_bytes(), x_share), reply))
    }
    fn finish(&self, private: &[u8], reply: &[u8]) -> Option<Secret> {
        let (x, kem_private) = private.split_at_checked(32)?;
        let (kem_reply, x_reply) = reply.split_at_checked(REPLY)?;
        let x = StaticSecret::from(<[u8; 32]>::try_from(x).ok()?);
        let kem_secret = MlKem::K768.finish(kem_private, kem_reply)?;
        Some(combine(&kem_secret, &x25519(&x, x_reply)?, x_reply, PublicKey::from(&x).as_bytes()))
    }
}
