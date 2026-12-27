use aws_lc_rs::{
    aead::{AES_256_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey},
    hkdf::{HKDF_SHA256, KeyType, Prk, Salt},
    hmac,
};
use hapteron::{BEFORE, Seal, Sealing};

const TAG: usize = 16;

/// How many messages share a key, as a power of two.
const ROTATE: u32 = 20;

struct Len(usize);

impl KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// The keys of a stream. Every implementation has to derive the same ones. A stream needs a new one every 2^20 messages.
struct Schedule<K> {
    prk: Prk,
    salt: hmac::Key,
    make: fn(&Prk, u64) -> K,
    generation: u64,
    key: K,
}

fn expand<const N: usize>(prk: &Prk, info: &[&[u8]]) -> [u8; N] {
    let mut out = [0; N];
    prk.expand(info, Len(N)).and_then(|okm| okm.fill(&mut out)).expect("short enough");
    out
}

impl<K> Schedule<K> {
    fn new(secret: &[u8], stream: &[u8], make: fn(&Prk, u64) -> K) -> Self {
        let prk = Salt::new(HKDF_SHA256, stream).extract(secret);
        let salt = hmac::Key::new(hmac::HMAC_SHA256, &expand::<32>(&prk, &[b"Hapteron/1 salt"]));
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
        salt.copy_from_slice(&hmac::sign(&self.salt, &position.to_be_bytes()).as_ref()[..16]);
    }
}

fn derive<const N: usize>(prk: &Prk, generation: u64) -> [u8; N] {
    expand(prk, &[b"Hapteron/1 seal", &generation.to_be_bytes()])
}

/// HMAC-SHA-256, cut to 16 bytes. It does not encrypt.
pub struct Hmac;

struct HmacSealing(Schedule<hmac::Key>);

impl Seal for Hmac {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        false
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        let make = |prk: &Prk, j| hmac::Key::new(hmac::HMAC_SHA256, &derive::<32>(prk, j));
        Box::new(HmacSealing(Schedule::new(secret, stream, make)))
    }
}

impl Sealing for HmacSealing {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let (covered, tag) = frame.split_at_mut(frame.len() - TAG);
        tag.copy_from_slice(&hmac::sign(self.0.key(position), covered).as_ref()[..TAG]);
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let (covered, tag) = frame.split_at(frame.len() - TAG);
        let right = hmac::sign(self.0.key(position), covered);
        aws_lc_rs::constant_time::verify_slices_are_equal(&right.as_ref()[..TAG], tag).is_ok()
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}

/// A key, and what makes the nonces.
struct AeadKey(LessSafeKey, [u8; 12]);

impl AeadKey {
    fn new(algorithm: &'static aws_lc_rs::aead::Algorithm, prk: &Prk, generation: u64) -> Self {
        let k: [u8; 44] = derive(prk, generation);
        let key = UnboundKey::new(algorithm, &k[..32]).expect("32 bytes");
        AeadKey(LessSafeKey::new(key), k[32..].try_into().expect("12 bytes"))
    }

    fn nonce(&self, position: u64) -> Nonce {
        let mut nonce = self.1;
        nonce[4..].iter_mut().zip(position.to_be_bytes()).for_each(|(n, p)| *n ^= p);
        Nonce::assume_unique_for_key(nonce)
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

struct AeadSealing(Schedule<AeadKey>);

impl Seal for Aead {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        true
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        let make = match self {
            Aead::Aes256Gcm => |prk: &Prk, j| AeadKey::new(&AES_256_GCM, prk, j),
            Aead::ChaCha20Poly1305 => |prk: &Prk, j| AeadKey::new(&CHACHA20_POLY1305, prk, j),
        };
        Box::new(AeadSealing(Schedule::new(secret, stream, make)))
    }
}

impl Sealing for AeadSealing {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let key = self.0.key(position);
        let (before, rest) = frame.split_at_mut(BEFORE);
        let (message, end) = rest.split_at_mut(rest.len() - TAG);
        let tag = key.0.seal_in_place_separate_tag(key.nonce(position), Aad::from(&*before), message);
        end.copy_from_slice(tag.expect("the message is short enough").as_ref());
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let key = self.0.key(position);
        let (before, rest) = frame.split_at_mut(BEFORE);
        key.0.open_in_place(key.nonce(position), Aad::from(&*before), rest).is_ok()
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}

/// AES-256-GCM without a plaintext: it authenticates and does not encrypt. For long messages this is much faster than
/// [`Hmac`].
pub struct Gmac;

struct GmacSealing(Schedule<AeadKey>);

impl Seal for Gmac {
    fn tag_len(&self) -> usize {
        TAG
    }
    fn conceals(&self) -> bool {
        false
    }
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing> {
        Box::new(GmacSealing(Schedule::new(secret, stream, |prk, j| AeadKey::new(&AES_256_GCM, prk, j))))
    }
}

impl Sealing for GmacSealing {
    fn seal(&mut self, position: u64, frame: &mut [u8]) {
        let key = self.0.key(position);
        let (covered, end) = frame.split_at_mut(frame.len() - TAG);
        let tag = key.0.seal_in_place_separate_tag(key.nonce(position), Aad::from(&*covered), &mut []);
        end.copy_from_slice(tag.expect("the message is short enough").as_ref());
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let key = self.0.key(position);
        let (covered, tag) = frame.split_at_mut(frame.len() - TAG);
        let mut tag: [u8; TAG] = (&*tag).try_into().expect("16 bytes");
        key.0.open_in_place(key.nonce(position), Aad::from(&*covered), &mut tag).is_ok()
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        self.0.salt(position, salt);
    }
}
