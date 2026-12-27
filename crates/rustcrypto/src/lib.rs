//! Algorithms for `hapteron`, implemented in Rust by the RustCrypto and dalek projects.
//!
//! `hapteron-awslc` has the same ones except SLH-DSA, from other authors in another language. Both use the same numbers,
//! so that one side can use this package and the other side that one.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod agreement;
mod hash;
mod key;
mod seal;

use hapteron::{Id, Modules, numbers::*};

pub use agreement::{MlKem, XWing};
pub use hash::Sha;
pub use key::{Signature, generate, new_key, signer};
pub use seal::{Aead, Gmac, Hmac};

/// Everything in this package, and the limits that need no algorithm.
pub fn modules() -> Modules {
    let n = Id::Number;
    Modules::new()
        .with_usual_limits()
        .with_hash(n(SHA_256), Sha::S256)
        .with_hash(n(SHA_384), Sha::S384)
        .with_hash(n(SHA_512), Sha::S512)
        .with_key(n(ML_DSA_44), Signature::MlDsa44)
        .with_key(n(ML_DSA_65), Signature::MlDsa65)
        .with_key(n(ML_DSA_87), Signature::MlDsa87)
        .with_key(n(SLH_DSA_SHA2_128S), Signature::SlhDsaSha2_128s)
        .with_key(n(ED25519), Signature::Ed25519)
        .with_key(n(P256), Signature::P256)
        .with_seal(n(HMAC_SHA_256_128), Hmac)
        .with_seal(n(AES_256_GMAC), Gmac)
        .with_seal(n(AES_256_GCM), Aead::Aes256Gcm)
        .with_seal(n(CHACHA20_POLY1305), Aead::ChaCha20Poly1305)
        .with_agreement(n(ML_KEM_768), MlKem::K768)
        .with_agreement(n(ML_KEM_1024), MlKem::K1024)
        .with_agreement(n(X_WING), XWing)
}

/// Random bytes, for nonces.
///
/// # Panics
/// If the operating system has none.
pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("random numbers");
    b
}
