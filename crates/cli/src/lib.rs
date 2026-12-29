//! What `hapteron` and `hapterond` share: names, and where private keys come from.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench;
pub mod show;

use hapteron::{Domain, Id, Kind, Modules, Native, Refusal, Signer, Statement, numbers::*};
use hapteron_engine::{Remote, SIGNATURES, open_key_file, write_key_file};

/// Any error, as a text for people.
pub type Failure = Box<dyn std::error::Error>;

/// The kinds of statements and their names.
pub const KINDS: [(&str, Kind); 8] = [
    ("grant", Kind::Grant),
    ("revoke", Kind::Revoke),
    ("revoke-all", Kind::RevokeAll),
    ("message", Kind::Message),
    ("invite", Kind::Invite),
    ("open", Kind::Open),
    ("checkpoint", Kind::Checkpoint),
    ("list", Kind::List),
];

/// All algorithms of both packages. Where both have the same one, the one from AWS-LC is used, because it is faster.
pub fn modules() -> Modules {
    hapteron_rustcrypto::modules().merge(hapteron_awslc::modules())
}

/// A domain with SHA-256.
pub fn domain(name: &str) -> Domain {
    modules().domain(Id::Number(SHA_256), name.as_bytes()).expect("a name that is not too long")
}

/// A signer for a private key.
pub fn signer(id: i32, private: &[u8]) -> Option<Native> {
    hapteron_awslc::signer(id, private).or_else(|| hapteron_rustcrypto::signer(id, private))
}

/// Bytes as text.
pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Text as bytes. Spaces and line breaks do not count.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u32>> = s.chars().filter(|c| !c.is_whitespace()).map(|c| c.to_digit(16)).collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks(2).map(|p| (p[0] * 16 + p[1]) as u8).collect())
}

/// Make a private key and write it to a new file that only this user can read. The result is its authority.
pub fn make_key(algorithm: &str, path: &str) -> Result<Vec<u8>, Failure> {
    let known = SIGNATURES.iter().find(|(n, _)| *n == algorithm);
    let (_, id) = known.ok_or_else(|| format!("there is no algorithm {algorithm}"))?;
    let private = hapteron_rustcrypto::generate(*id).ok_or("no key could be made")?;
    let authority = signer(*id, &private).ok_or("no key could be made")?.authority().to_vec();
    write_key_file(path, *id, &private)?;
    Ok(authority)
}

/// Read a private key from a file. The number is that of its algorithm.
pub fn read_key(path: &str) -> Result<(i32, Native), Failure> {
    let (id, private) = open_key_file(path)?;
    Ok((id, signer(id, &private).ok_or_else(|| format!("{path}: {}", Refusal::BadKey))?))
}

/// A private key, or access to one.
pub enum Found {
    /// It is in this process.
    Here(Native),
    /// A `hapterond` keeps it, and has to see everything that it signs.
    There(Remote),
}

impl Signer for Found {
    fn authority(&self) -> &[u8] {
        match self {
            Found::Here(k) => k.authority(),
            Found::There(k) => Signer::authority(k),
        }
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        match self {
            Found::Here(k) => k.prove(statement),
            Found::There(k) => k.prove(statement),
        }
    }
}

/// The key in a file, or the one that a server keeps if the name looks like `SOCKET#NAME`.
pub fn find_key(name: &str) -> Result<Found, Failure> {
    if let Some((socket, key)) = name.split_once('#') {
        return Ok(Found::There(Remote::new(socket, key)?));
    }
    Ok(Found::Here(read_key(name)?.1))
}
