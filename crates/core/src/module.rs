use alloc::{boxed::Box, sync::Arc, vec::Vec};

use crate::{Cut, Refusal, Secret};

/// What a module is called: a registered number, or a name that its author chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Id<'a> {
    /// A number from the IANA registries for COSE or, for key agreement, HPKE. Never 0. See [`numbers`].
    Number(i32),
    /// 1 to 255 bytes. Nobody has to be asked.
    Name(&'a [u8]),
}

impl<'a> Id<'a> {
    /// Read one, as it stands inside an authority.
    pub fn read(cut: &mut Cut<'a>) -> Result<Self, Refusal> {
        match cut.number(4)? as u32 {
            0 => match cut.number(1)? as usize {
                0 => Err(Refusal::Malformed),
                n => Ok(Id::Name(cut.take(n)?)),
            },
            n => Ok(Id::Number(n as i32)),
        }
    }

    /// Write it to the end of `out`.
    pub fn write(&self, out: &mut Vec<u8>) -> Result<(), Refusal> {
        match *self {
            Id::Number(0) => return Err(Refusal::Malformed),
            Id::Number(n) => out.extend_from_slice(&n.to_be_bytes()),
            Id::Name(name) => {
                let n = u8::try_from(name.len()).map_err(|_| Refusal::TooLong)?;
                if n == 0 {
                    return Err(Refusal::Malformed);
                }
                out.extend_from_slice(&[0, 0, 0, 0, n]);
                out.extend_from_slice(name);
            }
        }
        Ok(())
    }
}

/// Numbers of the usual algorithms.
pub mod numbers {
    /// Hash.
    pub const SHA_256: i32 = -16;
    /// Hash.
    pub const SHA_384: i32 = -43;
    /// Hash.
    pub const SHA_512: i32 = -44;

    /// Signature, FIPS 204.
    pub const ML_DSA_44: i32 = -48;
    /// Signature, FIPS 204.
    pub const ML_DSA_65: i32 = -49;
    /// Signature, FIPS 204.
    pub const ML_DSA_87: i32 = -50;
    /// Signature, RFC 8032.
    pub const ED25519: i32 = -19;
    /// Signature with ECDSA on P-256 and SHA-256.
    pub const P256: i32 = -9;
    /// Signature, FIPS 205. Private number.
    pub const SLH_DSA_SHA2_128S: i32 = -70101;

    /// Limit, see [`BeginsWith`](crate::BeginsWith). Private number.
    pub const BEGINS_WITH: i32 = -70130;
    /// Limit, see [`TimeWindow`](crate::TimeWindow). Private number.
    pub const TIME_WINDOW: i32 = -70131;

    /// Seal: encrypts and authenticates.
    pub const AES_256_GCM: i32 = 3;
    /// Seal: encrypts and authenticates.
    pub const CHACHA20_POLY1305: i32 = 24;
    /// Seal: HMAC-SHA-256 cut to 16 bytes, which only authenticates. Private number.
    pub const HMAC_SHA_256_128: i32 = -70140;
    /// Seal: GMAC with AES-256, which only authenticates. Private number.
    pub const AES_256_GMAC: i32 = -70141;

    /// Agreement, FIPS 203.
    pub const ML_KEM_768: i32 = 0x0041;
    /// Agreement, FIPS 203.
    pub const ML_KEM_1024: i32 = 0x0042;
    /// Agreement: X25519 and ML-KEM-768 together.
    pub const X_WING: i32 = 0x647A;
}

/// A hash function.
pub trait Hash: Send + Sync {
    /// How many bytes come out, at most 64.
    fn width(&self) -> usize;
    /// Hash the parts one after another, as if they were one byte string. `out` has [`width`](Hash::width) bytes.
    fn run(&self, parts: &[&[u8]], out: &mut [u8]);
    /// The same for something that arrives in pieces.
    fn start(&self) -> Box<dyn Hashing>;
}

/// A hash that is not finished.
pub trait Hashing: Send {
    /// What comes next.
    fn add(&mut self, piece: &[u8]);
    /// `out` has [`width`](Hash::width) bytes.
    fn finish(self: Box<Self>, out: &mut [u8]);
}

/// A way to check that the holder of a key authorised a message: usually a signature algorithm.
pub trait Key: Send + Sync {
    /// `params` is the public key. The message is a digest.
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool;
}

/// What a [`Limit`] may look at besides the message.
pub struct Moment<'a> {
    /// Unix time in seconds, as the caller gave it.
    pub now: u64,
    /// The modules in use.
    pub modules: &'a Modules,
}

/// A condition that narrows an authority.
pub trait Limit: Send + Sync {
    /// Whether the message stays within the limit.
    fn allow(&self, at: &Moment<'_>, params: &[u8], message: &[u8], witness: &[u8]) -> bool;
}

/// Tags for the messages of a stream, with or without encryption.
pub trait Seal: Send + Sync {
    /// How many bytes a tag has.
    fn tag_len(&self) -> usize;
    /// Whether it also hides the content. Then it has to provide salts.
    fn conceals(&self) -> bool;
    /// Derive the keys of one stream from a shared secret.
    fn start(&self, secret: &[u8], stream: &[u8]) -> Box<dyn Sealing>;
}

/// The keys of one stream. Nothing here may allocate.
pub trait Sealing: Send {
    /// Write the tag to the end of `frame`. It covers everything in front of it. The message, which begins after
    /// [`BEFORE`](crate::BEFORE) bytes, may be encrypted in place. A position is never used twice.
    fn seal(&mut self, position: u64, frame: &mut [u8]);
    /// Whether the tag at the end of `frame` is right. If so, the message has been decrypted in place.
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool;
    /// Something that nobody without the key can guess, and different for each position. It goes into the checkpoints, so
    /// that their hashes do not betray an encrypted message. A seal that hides nothing is never asked.
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]);
}

/// A way to agree on a secret in one round trip: usually a key encapsulation mechanism. It draws its own random numbers.
pub trait Agreement: Send + Sync {
    /// The reader begins: a private state to keep, and what to send.
    fn invite(&self) -> Option<(Secret, Vec<u8>)>;
    /// The source answers: the secret, and what to send back.
    fn accept(&self, share: &[u8]) -> Option<(Secret, Vec<u8>)>;
    /// The reader finishes: the same secret.
    fn finish(&self, private: &[u8], reply: &[u8]) -> Option<Secret>;
}

/// A secret that a source and a reader share, and the seal that they use it for.
pub(crate) type Shared = (Arc<dyn Seal>, Secret);

struct Table<T: ?Sized>(Vec<(Vec<u8>, Arc<T>)>);

impl<T: ?Sized> Table<T> {
    fn set(&mut self, id: Id<'_>, module: Arc<T>) {
        let mut name = Vec::new();
        id.write(&mut name).expect("a module needs a number other than 0 or a name of 1 to 255 bytes");
        self.0.retain(|(n, _)| *n != name);
        self.0.push((name, module));
    }

    fn get(&self, id: Id<'_>) -> Result<&Arc<T>, Refusal> {
        let found = self.0.iter().find(|(name, _)| match id {
            Id::Number(n) => name[..4] == n.to_be_bytes(),
            Id::Name(n) => name[..4] == [0; 4] && name[5..] == *n,
        });
        found.map(|(_, module)| module).ok_or(Refusal::UnknownModule)
    }

    fn remove(&mut self, id: Id<'_>) {
        let mut name = Vec::new();
        if id.write(&mut name).is_ok() {
            self.0.retain(|(n, _)| *n != name);
        }
    }
}

impl<T: ?Sized> Clone for Table<T> {
    fn clone(&self) -> Self {
        Table(self.0.clone())
    }
}

impl<T: ?Sized> Default for Table<T> {
    fn default() -> Self {
        Table(Vec::new())
    }
}

/// The algorithms in use, each under its number or name.
///
/// Nothing else in this crate mentions an algorithm. Adding one changes no answer about authorities that do not name it,
/// and without one, everything that relied on it is refused.
#[derive(Clone, Default)]
pub struct Modules {
    hashes: Table<dyn Hash>,
    keys: Table<dyn Key>,
    limits: Table<dyn Limit>,
    seals: Table<dyn Seal>,
    agreements: Table<dyn Agreement>,
}

macro_rules! kinds {
    ($($(#[$doc:meta])* $table:ident $add:ident $get:ident $drop:ident $kind:ident;)*) => {
        impl Modules { $(
            $(#[$doc])*
            #[must_use]
            pub fn $add(mut self, id: Id<'_>, module: impl $kind + 'static) -> Self {
                self.$table.set(id, Arc::new(module));
                self
            }
            /// The module under this number or name.
            pub fn $get(&self, id: Id<'_>) -> Result<&Arc<dyn $kind>, Refusal> {
                self.$table.get(id)
            }
            /// Take a module out of use.
            #[must_use]
            pub fn $drop(mut self, id: Id<'_>) -> Self {
                self.$table.remove(id);
                self
            }
        )* }
    };
}

kinds! {
    /// Add a hash function.
    hashes with_hash hash without_hash Hash;
    /// Add a signature algorithm.
    keys with_key key without_key Key;
    /// Add a limit.
    limits with_limit limit without_limit Limit;
    /// Add a seal.
    seals with_seal seal without_seal Seal;
    /// Add a key agreement.
    agreements with_agreement agreement without_agreement Agreement;
}

impl Modules {
    /// None at all.
    pub fn new() -> Self {
        Self::default()
    }

    /// The two limits that come with this crate. They contain no algorithm.
    #[must_use]
    pub fn with_usual_limits(self) -> Self {
        self.with_limit(Id::Number(numbers::BEGINS_WITH), crate::BeginsWith)
            .with_limit(Id::Number(numbers::TIME_WINDOW), crate::TimeWindow)
    }

    /// Everything from both. Where both have a module under the same name, `other` wins.
    #[must_use]
    pub fn merge(mut self, other: Modules) -> Self {
        fn join<T: ?Sized>(a: &mut Table<T>, b: Table<T>) {
            a.0.retain(|(n, _)| !b.0.iter().any(|(m, _)| m == n));
            a.0.extend(b.0);
        }
        join(&mut self.hashes, other.hashes);
        join(&mut self.keys, other.keys);
        join(&mut self.limits, other.limits);
        join(&mut self.seals, other.seals);
        join(&mut self.agreements, other.agreements);
        self
    }
}
