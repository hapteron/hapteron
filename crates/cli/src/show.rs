//! What the bytes of authorities and frames mean, for people.

use std::fmt::Write as _;

use hapteron::{Cut, Grant, Header, Id, Kind, Refusal, Revocation, Type, numbers::*};
use hapteron_engine::SIGNATURES;

use crate::{domain, hex};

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

/// A number of seconds since 1970.
pub fn time(seconds: u64) -> String {
    if seconds == u64::MAX {
        return "the end of time".into();
    }
    // The years of this calculation begin in March, so that February with its leap day comes last.
    let (days, rest) = (seconds / 86_400 + 719_468, seconds % 86_400);
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let (day, month) = (day - (153 * month + 2) / 5 + 1, if month < 10 { month + 3 } else { month - 9 });
    let year = era * 400 + year + u64::from(month < 3);
    format!("{year}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC", rest / 3600, rest / 60 % 60, rest % 60)
}

/// The hash of an authority. It is the same in every domain with SHA-256.
fn id(authority: &[u8]) -> String {
    hex(&domain("").id(authority))
}

/// The key that signed something, in one line.
pub fn signer(authority: &[u8]) -> String {
    let mut a = Cut::new(authority);
    match a.number(1).and_then(|_| Id::read(&mut a)) {
        Ok(algorithm) => format!("{} key with the id {}", name(algorithm), id(authority)),
        Err(_) => format!("authority with the id {}", id(authority)),
    }
}

/// An authority, one line for each part, and its id. `None` if these bytes are something else.
pub fn authority(a: &[u8]) -> Option<String> {
    let mut out = String::new();
    part(a, 0, &mut out).ok()?;
    Some(format!("{out}id {}\n", id(a)))
}

/// The same inside of a frame, where the bytes can be anything.
fn inside(a: &[u8]) -> String {
    authority(a).unwrap_or_else(|| format!("something that is not an authority: {}\n", short(a)))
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

/// What a file contains: frames one after another, or an authority.
pub fn file(b: &[u8]) -> String {
    let (mut out, mut rest) = (String::new(), b);
    while let Ok(Some(head)) = Header::read(rest)
        && let Some((one, others)) = rest.split_at_checked(head.length as usize)
        && let Ok(text) = frame(one)
    {
        out += &text;
        rest = others;
    }
    match (rest.len(), b.len()) {
        (0, 1..) => out,
        (n, all) if n < all => format!("{out}{n} more bytes, which are not a frame\n"),
        _ => inside(b),
    }
}

fn frame(f: &[u8]) -> Result<String, Refusal> {
    let head = Header::read(f)?.ok_or(Refusal::Malformed)?;
    let mut b = Cut::new(&f[hapteron::HEAD..]);
    let mut out = String::new();
    let stream = |b: &mut Cut<'_>| b.take(8).map(hex);
    let _ = match head.kind {
        Type::Invite => {
            let mut c = Cut::new(b.sized()?);
            let (nonce, until, reader) = (c.take(32)?, c.number(8)?, c.sized()?);
            let _ = writeln!(out, "an invitation, {} bytes, number {}, until {}", f.len(), short(nonce), time(until));
            if !reader.is_empty() {
                let _ = write!(out, "from {}", inside(reader));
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
                let _ = write!(out, "by {}", inside(author));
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
        Type::Grant => {
            let g = Grant::read(f)?;
            let _ = writeln!(out, "a grant, {} bytes, from {} until {}", f.len(), time(g.since), time(g.until));
            let _ = write!(out, "by {}to {}", inside(&g.grantor), inside(&g.grantee));
            writeln!(out, "epoch {}, proof: {} bytes", g.epoch, g.evidence.len())
        }
        Type::Revocation => {
            let r = Revocation::read(f)?;
            let _ = write!(out, "a revocation, {} bytes\nby {}", f.len(), inside(&r.author));
            let _ = writeln!(out, "{}", ends(&r)?);
            writeln!(out, "proof: {} bytes", r.evidence.len())
        }
    };
    Ok(out)
}

/// What ends with a revocation. The hashes in it are taken to be SHA-256.
fn ends(r: &Revocation) -> Result<String, Refusal> {
    let mut c = Cut::new(&r.content);
    c.take(32)?;
    Ok(match r.kind {
        Kind::RevokeAll => format!("ends all grants and streams of epoch {} and before", c.number(8)?),
        Kind::Grant => {
            let (grantee, _, until) = (c.take(32)?, c.number(8)?, c.number(8)?);
            format!("ends the grant to the authority with the id {} until {}", hex(grantee), time(until))
        }
        Kind::Open => "ends a stream".into(),
        kind => format!("ends a statement of kind {}", kind as u8),
    })
}
