//! What the bytes of authorities, proofs and frames mean, for people.

use std::fmt::Write as _;

use hapteron::{Cut, Header, Id, Refusal, Type, numbers::*};

use crate::{SIGNATURES, hex};

const OTHERS: [(&str, i32); 12] = [
    ("SHA-256", SHA_256),
    ("SHA-384", SHA_384),
    ("SHA-512", SHA_512),
    ("begins with", BEGINS_WITH),
    ("time window", TIME_WINDOW),
    ("AES-256-GCM", AES_256_GCM),
    ("ChaCha20-Poly1305", CHACHA20_POLY1305),
    ("HMAC-SHA-256", HMAC_SHA_256_128),
    ("AES-256-GMAC", AES_256_GMAC),
    ("ML-KEM-768", ML_KEM_768),
    ("ML-KEM-1024", ML_KEM_1024),
    ("X-Wing", X_WING),
];

fn name(id: Id<'_>) -> String {
    match id {
        Id::Number(n) => match SIGNATURES.iter().chain(&OTHERS).find(|(_, i)| *i == n) {
            Some((name, _)) => (*name).into(),
            None => format!("module {n}"),
        },
        Id::Name(n) => format!("module \"{}\"", String::from_utf8_lossy(n)),
    }
}

/// At most 32 bytes in full.
fn short(b: &[u8]) -> String {
    match b.len() {
        0 => "nothing".into(),
        1..=32 => hex(b),
        n => format!("{}… ({n} bytes)", hex(&b[..8])),
    }
}

/// An authority, one line for each part.
pub fn authority(a: &[u8]) -> String {
    let mut out = String::new();
    if part(a, 0, &mut out).is_err() {
        out = format!("not an authority: {}\n", short(a));
    }
    out
}

fn part(a: &[u8], depth: usize, out: &mut String) -> Result<(), Refusal> {
    let mut a = Cut::new(a);
    let _ = write!(out, "{}", "  ".repeat(depth));
    let line = match a.number(1)? {
        1 => format!("{} key {}", name(Id::read(&mut a)?), short(a.rest())),
        2 => {
            let _ = writeln!(out, "only within {}: {}", name(Id::read(&mut a)?), short(a.sized()?));
            return part(a.rest(), depth + 1, out);
        }
        3 => {
            let (need, count) = (a.number(1)?, a.number(1)?);
            let _ = writeln!(out, "{need} of these {count}:");
            return (0..count).try_for_each(|_| part(a.sized()?, depth + 1, out));
        }
        4 => format!("one of a list with the {} root {}", name(Id::read(&mut a)?), short(a.rest())),
        _ => return Err(Refusal::Malformed),
    };
    let _ = writeln!(out, "{line}");
    Ok(())
}

/// A frame.
pub fn frame(f: &[u8]) -> Result<String, Refusal> {
    let head = Header::read(f)?.ok_or(Refusal::Malformed)?;
    if head.length as usize != f.len() {
        return Err(Refusal::Malformed);
    }
    let mut b = Cut::new(&f[hapteron::HEAD..]);
    let mut out = String::new();
    let stream = |b: &mut Cut<'_>| b.take(8).map(hex);
    let _ = match head.kind {
        Type::Invite => {
            let mut c = Cut::new(b.sized()?);
            let (nonce, until, reader) = (c.take(32)?, c.number(8)?, c.sized()?);
            let _ = writeln!(out, "an invitation, {} bytes, number {}, until {until}", f.len(), short(nonce));
            if !reader.is_empty() {
                let _ = write!(out, "from {}", authority(reader));
            }
            for _ in 0..c.number(1)? {
                let (seal, agreement, share) = (Id::read(&mut c)?, Id::read(&mut c)?, c.sized()?);
                let _ = writeln!(out, "offers {} with {}, {} bytes", name(seal), name(agreement), share.len());
            }
            writeln!(out, "proof: {} bytes", b.rest().len())
        }
        Type::Open => {
            let (fields, author) = (b.sized()?, b.sized()?);
            let _ = writeln!(out, "a stream is opened, {} bytes, of which {} are terms", f.len(), fields.len());
            if !author.is_empty() {
                let _ = write!(out, "by {}", authority(author));
            }
            writeln!(out, "proof: {} bytes", b.rest().len())
        }
        Type::Data => {
            let (s, position) = (stream(&mut b)?, b.number(8)?);
            writeln!(out, "message {position} of stream {s}…, {} bytes with everything", f.len())
        }
        Type::Checkpoint => {
            let (s, first, count) = (stream(&mut b)?, b.number(8)?, b.number(4)?);
            writeln!(out, "a checkpoint of stream {s}…, {} bytes, for {count} messages from {first}", f.len())
        }
        Type::Evidence => {
            let (fields, _) = (b.sized()?, b.sized()?);
            let (first, count) = (b.number(8)?, b.number(4)?);
            let _ = writeln!(out, "evidence, {} bytes, of which {} are terms", f.len(), fields.len());
            writeln!(out, "from a checkpoint for {count} messages from {first}")
        }
    };
    Ok(out)
}
