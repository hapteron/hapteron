//! What `hapteron` and `hapterond` share: names of algorithms, and files with keys.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod bench;
pub mod show;

use std::{fs, io, path::Path};

use hapteron::{Domain, Id, Kind, Modules, Native, Signer, numbers::*};
use hapteron_engine::Remote;

/// Any error, as a text for people.
pub type Failure = Box<dyn std::error::Error>;

/// The signature algorithms and their names.
pub const SIGNATURES: [(&str, i32); 6] = [
    ("ml-dsa-44", ML_DSA_44),
    ("ml-dsa-65", ML_DSA_65),
    ("ml-dsa-87", ML_DSA_87),
    ("slh-dsa-sha2-128s", SLH_DSA_SHA2_128S),
    ("ed25519", ED25519),
    ("p-256", P256),
];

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
pub fn make_key(algorithm: &str, path: &Path) -> Result<Vec<u8>, Failure> {
    let (name, id) = SIGNATURES.iter().find(|(n, _)| *n == algorithm).ok_or("there is no such algorithm")?;
    let private = hapteron_rustcrypto::generate(*id).ok_or("no key could be made")?;
    let authority = signer(*id, &private).ok_or("no key could be made")?.authority().to_vec();
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let text = format!("# A private key for hapteron. Whoever has it can sign.\n{name} {}\n", hex(&private));
    io::Write::write_all(&mut options.open(path)?, text.as_bytes())?;
    Ok(authority)
}

/// Read a private key from a file.
pub fn read_key(path: &Path) -> Result<Native, Failure> {
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::mode(&fs::metadata(path)?) & 0o077 != 0 {
        return Err(format!("others can read {}: use chmod 600", path.display()).into());
    }
    let text = fs::read_to_string(path)?;
    let line = text.lines().find(|l| !l.starts_with('#') && !l.trim().is_empty());
    let (name, private) = line.and_then(|l| l.split_once(' ')).ok_or("this is not a private key")?;
    let (_, id) = SIGNATURES.iter().find(|(n, _)| *n == name).ok_or("there is no such algorithm")?;
    let private = hapteron::Secret::new(unhex(private).ok_or("this is not a private key")?);
    signer(*id, &private).ok_or_else(|| "this is not a private key".into())
}

/// A signer from a file, or from a server if the name looks like `SOCKET#NAME`.
pub fn find_signer(name: &str) -> Result<Box<dyn Signer>, Failure> {
    if let Some((socket, key)) = name.split_once('#') {
        return Ok(Box::new(Remote::new(socket, key)?));
    }
    Ok(Box::new(read_key(Path::new(name))?))
}
