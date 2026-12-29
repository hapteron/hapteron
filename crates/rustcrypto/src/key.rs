use getrandom::SysRng;
use hapteron::{Id, Key, Native, Refusal, Secret, numbers::*};
use ml_dsa::{B32, ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, VerifyingKey};
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use slh_dsa::Sha2_128s;

/// The signature algorithms.
#[derive(Clone, Copy, Debug)]
pub enum Signature {
    /// FIPS 204.
    MlDsa44,
    /// FIPS 204.
    MlDsa65,
    /// FIPS 204.
    MlDsa87,
    /// FIPS 205. It relies on nothing but SHA-256. Signing is slow and signatures are large.
    SlhDsaSha2_128s,
    /// RFC 8032.
    Ed25519,
    /// ECDSA on P-256 with SHA-256. A public key is x and y, a signature is r and s.
    P256,
}

fn ml_dsa<P: MlDsaParams>(public: &[u8], m: &[u8], signature: &[u8]) -> Option<bool> {
    let key = VerifyingKey::<P>::decode(public.try_into().ok()?);
    let signature = ml_dsa::Signature::<P>::decode(signature.try_into().ok()?)?;
    Some(key.verify_with_context(m, &[], &signature))
}

fn slh_dsa(public: &[u8], m: &[u8], signature: &[u8]) -> Option<bool> {
    let key = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public).ok()?;
    let signature = slh_dsa::Signature::try_from(signature).ok()?;
    Some(key.try_verify_with_context(m, &[], &signature).is_ok())
}

fn ed25519(public: &[u8], m: &[u8], signature: &[u8]) -> Option<bool> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(public.try_into().ok()?).ok()?;
    Some(key.verify(m, &ed25519_dalek::Signature::from_slice(signature).ok()?).is_ok())
}

fn p256(public: &[u8], m: &[u8], signature: &[u8]) -> Option<bool> {
    let xy: &[u8; 64] = public.try_into().ok()?;
    let mut point = [4; 65];
    point[1..].copy_from_slice(xy);
    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point).ok()?;
    Some(key.verify(m, &p256::ecdsa::Signature::from_slice(signature).ok()?).is_ok())
}

impl Key for Signature {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        match self {
            Signature::MlDsa44 => ml_dsa::<MlDsa44>(params, message, witness),
            Signature::MlDsa65 => ml_dsa::<MlDsa65>(params, message, witness),
            Signature::MlDsa87 => ml_dsa::<MlDsa87>(params, message, witness),
            Signature::SlhDsaSha2_128s => slh_dsa(params, message, witness),
            Signature::Ed25519 => ed25519(params, message, witness),
            Signature::P256 => p256(params, message, witness),
        }
        .unwrap_or(false)
    }
}

/// A new private key for one of the signature algorithms. It has 32 bytes, and 64 for SLH-DSA.
pub fn generate(id: i32) -> Option<Secret> {
    match id {
        ML_DSA_44 | ML_DSA_65 | ML_DSA_87 | ED25519 => Some(crate::random::<32>().to_vec().into()),
        SLH_DSA_SHA2_128S => {
            let r = crate::random::<48>();
            let key = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(&r[..16], &r[16..32], &r[32..]);
            Some(key.to_vec().into())
        }
        P256 => loop {
            // A scalar has to be below the order of the curve. Nearly all of them are.
            let scalar = crate::random::<32>();
            if p256::ecdsa::SigningKey::from_slice(&scalar).is_ok() {
                return Some(scalar.to_vec().into());
            }
        },
        _ => None,
    }
}

/// This needs up to 230 KB on the stack. As a part of [`signer`], all other algorithms would need as much, and a thread has only
/// 128 KB with musl, the C library of Alpine.
#[inline(never)]
fn ml_dsa_signer<P: MlDsaParams + 'static>(id: Id<'_>, seed: &B32) -> Result<Native, Refusal>
where
    ExpandedSigningKey<P>: Send + Sync,
{
    let key = ExpandedSigningKey::<P>::from_seed(seed);
    let public = key.verifying_key().encode();
    Native::new(id, &public, move |m| Some(key.sign_randomized(m, &[], &mut SysRng).ok()?.encode().to_vec()))
}

/// A signer with a new private key that nobody else ever sees. It is gone when the program ends.
pub fn new_key(id: i32) -> Option<Native> {
    signer(id, &generate(id)?)
}

/// Something that signs with a private key from [`generate`].
pub fn signer(id: i32, private: &[u8]) -> Option<Native> {
    let (name, seed) = (Id::Number(id), || private.try_into().ok());
    match id {
        ML_DSA_44 => ml_dsa_signer::<MlDsa44>(name, seed()?),
        ML_DSA_65 => ml_dsa_signer::<MlDsa65>(name, seed()?),
        ML_DSA_87 => ml_dsa_signer::<MlDsa87>(name, seed()?),
        SLH_DSA_SHA2_128S => {
            let key = slh_dsa::SigningKey::<Sha2_128s>::try_from(private).ok()?;
            let public = slh_dsa::signature::Keypair::verifying_key(&key).to_bytes();
            Native::new(name, &public, move |m| {
                Some(key.try_sign_with_context(m, &[], Some(&crate::random::<16>())).ok()?.to_vec())
            })
        }
        ED25519 => {
            let key = ed25519_dalek::SigningKey::from_bytes(private.try_into().ok()?);
            let public = key.verifying_key().to_bytes();
            Native::new(name, &public, move |m| Some(key.try_sign(m).ok()?.to_bytes().to_vec()))
        }
        P256 => {
            let key = p256::ecdsa::SigningKey::from_slice(private).ok()?;
            let point = key.verifying_key().to_sec1_point(false);
            Native::new(name, &point.as_bytes()[1..], move |m| {
                let signature: p256::ecdsa::Signature = key.try_sign(m).ok()?;
                Some(signature.to_bytes().to_vec())
            })
        }
        _ => return None,
    }
    .ok()
}
