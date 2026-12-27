use aes_gcm::{Aes256Gcm, aead::AeadInOut};
use chacha20poly1305::ChaCha20Poly1305;
use hapteron::{BEFORE, Seal, Sealing};
use hkdf::Hkdf;
use hmac::{KeyInit, Mac};
use sha2::Sha256;

type HmacSha256 = hmac::Hmac<Sha256>;

const TAG: usize = 16;

/// How many messages share a key, as a power of two.
const ROTATE: u32 = 20;

/// The keys of a stream. Every implementation has to derive the same ones. A stream needs a new one every 2^20 messages.
struct Schedule<K> {
    prk: Hkdf<Sha256>,
    salt: HmacSha256,
    make: fn(&Hkdf<Sha256>, u64) -> K,
    generation: u64,
    key: K,
}

fn expand<const N: usize>(prk: &Hkdf<Sha256>, info: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    prk.expand_multi_info(info, &mut out).expect("short enough");
    out
}

impl<K> Schedule<K> {
    fn new(secret: &[u8], stream: &[u8], make: fn(&Hkdf<Sha256>, u64) -> K) -> Self {
        let prk = Hkdf::new(Some(stream), secret);
        let salt = HmacSha256::new_from_slice(&expand::<32>(&prk, &[b"Hapteron/1 salt"])).expect("any length");
        Schedule { salt, make, generation: 0, key: make(&prk, 0), prk }
    }

    fn key(&mut self, position: u64) -> &K {
        let generation = position >> ROTATE;
        if generation != self.generation {
            self.key = (self.make)(&self.prk, generation);
            self.generation = generation;
        }
        &self.key
    }

    fn salt(&self, position: u64, salt: &mut [u8; 16]) {
        salt.copy_from_slice(&self.salt.clone().chain_update(position.to_be_bytes()).finalize().into_bytes()[..16]);
    }
}

fn derive<const N: usize>(prk: &Hkdf<Sha256>, generation: u64) -> [u8; N] {
    expand(prk, &[b"Hapteron/1 seal", &generation.to_be_bytes()])
}

/// HMAC-SHA-256, cut to 16 bytes. It does not encrypt.
pub struct Hmac;

struct HmacSealing(Schedule<HmacSha256>);

impl Seal for Hmac {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        false
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        let make = |prk: &Hkdf<Sha256>, j| HmacSha256::new_from_slice(&derive::<32>(prk, j)).expect("any length");
        Box::new(HmacSealing(Schedule::new(secret, stream, make)))
    }
}

impl Sealing for HmacSealing {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let (covered, tag) = frame.split_at_mut(frame.len() - TAG);
        let right = self.0.key(position).clone().chain_update(covered).finalize().into_bytes();
        tag.copy_from_slice(&right[..TAG]);
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let (covered, tag) = frame.split_at(frame.len() - TAG);
        self.0.key(position).clone().chain_update(covered).verify_truncated_left(tag).is_ok()
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}

/// A key, and what makes the nonces.
struct AeadKey<A>(A, [u8; 12]);

impl<A: KeyInit> AeadKey<A> {
    fn new(prk: &Hkdf<Sha256>, generation: u64) -> Self {
        let k: [u8; 44] = derive(prk, generation);
        AeadKey(A::new_from_slice(&k[..32]).expect("32 bytes"), k[32..].try_into().expect("12 bytes"))
    }
}

impl<A> AeadKey<A> {
    fn nonce(&self, position: u64) -> [u8; 12] {
        let mut nonce = self.1;
        nonce[4..].iter_mut().zip(position.to_be_bytes()).for_each(|(n, p)| *n ^= p);
        nonce
    }
}

/// Authenticated encryption.
#[derive(Clone, Copy, Debug)]
pub enum Aead {
    /// AES with a key of 256 bits in Galois/counter mode.
    Aes256Gcm,
    /// RFC 8439.
    ChaCha20Poly1305,
}

struct AeadSealing<A>(Schedule<AeadKey<A>>);

impl Seal for Aead {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        true
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        match self {
            Aead::Aes256Gcm => Box::new(AeadSealing::<Aes256Gcm>(Schedule::new(secret, stream, AeadKey::new))),
            Aead::ChaCha20Poly1305 => {
                Box::new(AeadSealing::<ChaCha20Poly1305>(Schedule::new(secret, stream, AeadKey::new)))
            }
        }
    }
}

/// Encrypt `message` in place.
fn seal<A: AeadInOut>(key: &AeadKey<A>, position: u64, before: &[u8], message: &mut [u8], tag: &mut [u8]) {
    let nonce = key.nonce(position);
    let nonce = nonce[..].try_into().expect("12 bytes");
    let right = key.0.encrypt_inout_detached(nonce, before, message.into()).expect("the message is short enough");
    tag.copy_from_slice(&right);
}

/// Decrypt `message` in place if the tag is right.
fn open<A: AeadInOut>(key: &AeadKey<A>, position: u64, before: &[u8], message: &mut [u8], tag: &[u8]) -> bool {
    let nonce = key.nonce(position);
    let (nonce, tag) = (nonce[..].try_into().expect("12 bytes"), tag.try_into().expect("16 bytes"));
    key.0.decrypt_inout_detached(nonce, before, message.into(), tag).is_ok()
}

impl<A: AeadInOut + Send> Sealing for AeadSealing<A> {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let (before, rest) = frame.split_at_mut(BEFORE);
        let (message, tag) = rest.split_at_mut(rest.len() - TAG);
        seal(self.0.key(position), position, before, message, tag);
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let (before, rest) = frame.split_at_mut(BEFORE);
        let (message, tag) = rest.split_at_mut(rest.len() - TAG);
        open(self.0.key(position), position, before, message, tag)
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}

/// AES-256-GCM without a plaintext: it authenticates and does not encrypt.
pub struct Gmac;

struct GmacSealing(Schedule<AeadKey<Aes256Gcm>>);

impl Seal for Gmac {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        false
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        Box::new(GmacSealing(Schedule::new(secret, stream, AeadKey::new)))
    }
}

impl Sealing for GmacSealing {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let (covered, tag) = frame.split_at_mut(frame.len() - TAG);
        seal(self.0.key(position), position, covered, &mut [], tag);
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let (covered, tag) = frame.split_at(frame.len() - TAG);
        open(self.0.key(position), position, covered, &mut [], tag)
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}
