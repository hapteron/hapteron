use aws_lc_rs::{
    agreement::{ECDH_P256, PrivateKey},
    encoding::{AsBigEndian, EcPrivateKeyBin},
    rand::SystemRandom,
    signature::{
        self as s, EcdsaKeyPair, Ed25519KeyPair, KeyPair, PqdsaKeyPair, UnparsedPublicKey, VerificationAlgorithm,
    },
};
use hapteron::{Id, Key, Native, Secret, numbers::*};

/// The signature algorithms.
#[derive(Clone, Copy, Debug)]
pub enum Signature {
    /// FIPS 204.
    MlDsa44,
    /// FIPS 204.
    MlDsa65,
    /// FIPS 204.
    MlDsa87,
    /// RFC 8032.
    Ed25519,
    /// ECDSA on P-256 with SHA-256. A public key is x and y, a signature is r and s.
    P256,
}

impl Key for Signature {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        let algorithm: &'static dyn VerificationAlgorithm = match self {
            Signature::MlDsa44 => &s::ML_DSA_44,
            Signature::MlDsa65 => &s::ML_DSA_65,
            Signature::MlDsa87 => &s::ML_DSA_87,
            Signature::Ed25519 => &s::ED25519,
            Signature::P256 => {
                let Ok(xy) = <&[u8; 64]>::try_from(params) else { return false };
                let mut point = [4; 65];
                point[1..].copy_from_slice(xy);
                return UnparsedPublicKey::new(&s::ECDSA_P256_SHA256_FIXED, point).verify(message, witness).is_ok();
            }
        };
        UnparsedPublicKey::new(algorithm, params).verify(message, witness).is_ok()
    }
}

fn ml_dsa(id: i32) -> Option<&'static s::PqdsaSigningAlgorithm> {
    match id {
        ML_DSA_44 => Some(&s::ML_DSA_44_SIGNING),
        ML_DSA_65 => Some(&s::ML_DSA_65_SIGNING),
        ML_DSA_87 => Some(&s::ML_DSA_87_SIGNING),
        _ => None,
    }
}

/// A new private key for one of the signature algorithms. It has 32 bytes for all of them.
pub fn generate(id: i32) -> Option<Secret> {
    match id {
        ML_DSA_44 | ML_DSA_65 | ML_DSA_87 | ED25519 => Some(crate::random::<32>().to_vec().into()),
        P256 => {
            let pair = EcdsaKeyPair::generate(&s::ECDSA_P256_SHA256_FIXED_SIGNING).ok()?;
            let scalar: EcPrivateKeyBin<'static> = pair.private_key().as_be_bytes().ok()?;
            Some(scalar.as_ref().to_vec().into())
        }
        _ => None,
    }
}

/// A signer with a new private key that nobody else ever sees. It is gone when the program ends.
pub fn new_key(id: i32) -> Option<Native> {
    signer(id, &generate(id)?)
}

/// Something that signs with a private key from [`generate`].
pub fn signer(id: i32, private: &[u8]) -> Option<Native> {
    let name = Id::Number(id);
    match id {
        ED25519 => {
            let pair = Ed25519KeyPair::from_seed_unchecked(private).ok()?;
            let public = pair.public_key().as_ref().to_vec();
            Native::new(name, &public, move |m| Some(pair.try_sign(m).ok()?.as_ref().to_vec()))
        }
        P256 => {
            let point = PrivateKey::from_private_key(&ECDH_P256, private).ok()?.compute_public_key().ok()?;
            let algorithm = &s::ECDSA_P256_SHA256_FIXED_SIGNING;
            let pair = EcdsaKeyPair::from_private_key_and_public_key(algorithm, private, point.as_ref()).ok()?;
            Native::new(name, &point.as_ref()[1..], move |m| {
                Some(pair.sign(&SystemRandom::new(), m).ok()?.as_ref().to_vec())
            })
        }
        _ => {
            let algorithm = ml_dsa(id)?;
            let pair = PqdsaKeyPair::from_seed(algorithm, private).ok()?;
            let public = pair.public_key().as_ref().to_vec();
            Native::new(name, &public, move |m| {
                let mut signature = vec![0; algorithm.signature_len()];
                let n = pair.sign(m, &mut signature).ok()?;
                signature.truncate(n);
                Some(signature)
            })
        }
    }
    .ok()
}
