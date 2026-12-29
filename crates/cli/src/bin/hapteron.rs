//! Keys, proofs, grants and measurements on the command line.

use std::{
    env,
    fmt::Display,
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
    sync::Arc,
};

use hapteron::{Change, Digest, Domain, Grant, HEAD, Header, Kind, Refusal, Revocation, Signer, Type, proofs};
use hapteron_cli::{Failure, Found, bench, domain, find_key, hex, make_key, modules, show, unhex};
use hapteron_engine::{Place, Remote, Store, clock};

const USAGE: &str = "\
hapteron keygen ALGORITHM KEYFILE              make a private key and print its authority
hapteron authority KEY                         print the authority of a key
hapteron authority all|any|NUMBER AUTHORITY…   combine several: all of them, any of them, or at least so many
hapteron sign DOMAIN KEY FILE PROOF            prove that KEY authorised the content of FILE, and write the proof
hapteron verify DOMAIN AUTHORITY FILE PROOF    check that, and print who signed
hapteron evidence DOMAIN AUTHORITY FILE EVIDENCE   check that the content of FILE was a message of a stream
hapteron grant DOMAIN KEY AUTHORITY UNTIL GRANT    let AUTHORITY sign for KEY, and write the grant
hapteron revoke DOMAIN KEY FILE REVOCATION     end the grant in FILE, or the stream that FILE begins with
hapteron revoke DOMAIN KEY all REVOCATION      end all grants and streams that KEY has signed so far
hapteron record DOMAIN STORE FILE…             check grants and revocations, and remember them in STORE
hapteron show FILE                             print what an authority or a file with frames contains
hapteron keys SOCKET                           the keys that a hapterond keeps
hapteron stat SOCKET                           its counters
hapteron bench [signatures|messages|load|sharing|requests]

--grant GRANT   with sign: KEY signs for the authority that made this grant
--store STORE   with sign, verify, evidence, grant and revoke: use what STORE says about grants and revocations.
                grant and revoke also write to it.

ALGORITHM is ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s, ed25519 or p-256.
KEY is a file from keygen, or SOCKET#NAME for a key that a hapterond keeps.
AUTHORITY is what keygen prints, or a file with it.
UNTIL is a time from now, like 90m, 12h or 30d, or a number of seconds since 1970.
FILE can be - for the standard input. DOMAIN is a name for the place where the proof counts.";

/// Grants begin so many seconds ago, because the clocks of the verifiers differ.
const EARLIER: u64 = 600;

/// Say which file or key an error is about.
fn at<T>(name: &str, result: Result<T, impl Display>) -> Result<T, Failure> {
    result.map_err(|e| format!("{name}: {e}").into())
}

fn open(path: &str) -> Result<Box<dyn Read>, Failure> {
    Ok(if path == "-" { Box::new(io::stdin()) } else { Box::new(at(path, File::open(path))?) })
}

fn read(path: &str) -> Result<Vec<u8>, Failure> {
    let mut content = Vec::new();
    at(path, open(path)?.read_to_end(&mut content))?;
    Ok(content)
}

fn write(path: &str, content: &[u8]) -> Result<(), Failure> {
    at(path, fs::write(path, content))
}

/// The digest of a message that can be larger than the memory.
fn digest(domain: &Domain, path: &str) -> Result<Digest, Failure> {
    let (mut from, mut digester) = (open(path)?, domain.digester(Kind::Message));
    let mut piece = vec![0; 1 << 16];
    loop {
        match from.read(&mut piece) {
            Ok(0) => return Ok(digester.finish()),
            Ok(n) => digester.add(&piece[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return at(path, Err(e)),
        }
    }
}

fn authority(text: &str) -> Result<Vec<u8>, Failure> {
    let there = Path::new(text).exists();
    let content = if there { at(text, fs::read_to_string(text))? } else { text.into() };
    let why =
        if there { "this is not an authority" } else { "there is no such file, and it is not an authority either" };
    at(text, unhex(&content).filter(|a| show::authority(a).is_some()).ok_or(why))
}

fn combined(rule: &str, members: &[&str]) -> Result<Vec<u8>, Failure> {
    let members = members.iter().map(|m| authority(m)).collect::<Result<Vec<_>, _>>()?;
    let names: Vec<&[u8]> = members.iter().map(|m| &m[..]).collect();
    Ok(match rule {
        "all" => hapteron::all(&names)?,
        "any" => hapteron::any(&names)?,
        n => hapteron::threshold(at(n, n.parse::<u8>())?, &names)?,
    })
}

/// A time from now, or a number of seconds since 1970.
fn time(text: &str) -> Option<u64> {
    let (number, unit) = text.split_at(text.trim_end_matches(char::is_alphabetic).len());
    let seconds = match unit {
        "" => return number.parse().ok(),
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(seconds)?.checked_add(clock())
}

/// The place with this name. What is known there about grants and revocations comes from a file, if there is one.
fn place(name: &str, store: Option<&str>, writes: bool) -> Result<(Place, Arc<Store>), Failure> {
    let domain = domain(name);
    let store = Arc::new(match store {
        None => Store::new(domain.clone()),
        Some(path) if writes => Store::open(domain.clone(), path)?,
        Some(path) => Store::read_only(domain.clone(), path)?,
    });
    Ok((Place::new(modules(), domain).with_memory(store.clone()), store))
}

/// A proof that a key authorised the content of a file.
fn sign(domain: &Domain, name: &str, key: &Found, path: &str) -> Result<Vec<u8>, Failure> {
    let result = match key {
        Found::Here(key) => key.prove_digest(&digest(domain, path)?),
        Found::There(key) => key.prove(&domain.statement(Kind::Message, &read(path)?)),
    };
    if result == Err(Refusal::TooLong) {
        return Err(format!("{path}: a hapterond gets everything that it signs, and this is too long for it").into());
    }
    at(name, result)
}

/// A grant that a key can use now. Without a store, nobody knows whether its epoch has ended.
fn usable(place: &Place, store: Option<&Store>, path: &str, key: &Found) -> Result<Grant, Failure> {
    let grant = at(path, Grant::read(&read(path)?))?;
    if grant.grantee != key.authority() {
        return Err(format!("{path}: this grant is for another key").into());
    }
    if let Some(store) = store {
        store.apply(&Change::Epoch { authority: place.domain.id(&grant.grantor), epoch: grant.epoch })?;
    }
    at(path, place.world().check_grant(&grant))?;
    Ok(grant)
}

/// What a key signs to end something.
fn revocation(place: &Place, name: &str, key: &Found, what: &str) -> Result<Revocation, Failure> {
    if what == "all" {
        return at(name, Revocation::all(&place.world(), key));
    }
    // A stream can be long, but only the first frame counts here.
    let (mut file, mut frame) = (open(what)?, vec![0; HEAD]);
    at(what, file.read_exact(&mut frame))?;
    let head = at(what, Header::read(&frame).and_then(|h| h.ok_or(Refusal::Malformed)))?;
    at(what, file.take(u64::from(head.length) - HEAD as u64).read_to_end(&mut frame))?;
    at(what, Revocation::new(&place.domain, key, &frame))
}

/// Remember the grants and revocations in some files. After an error, go on with the others, because there can be a
/// revocation among them.
fn record(place: &Place, store: &Store, files: &[&str]) -> Result<(), Failure> {
    let (mut frames, mut errors) = (Vec::new(), Vec::new());
    for path in files {
        match read(path) {
            Ok(frame) => frames.push((path, frame)),
            Err(e) => errors.push(e.to_string()),
        }
    }
    let kind = |f: &[u8]| Header::read(f).ok().flatten().map(|head| head.kind);
    frames.sort_by_key(|(_, f)| kind(f) == Some(Type::Grant)); // a grant can be newer than a revocation
    for (path, f) in &frames {
        let w = place.world();
        let change = match kind(f) {
            Some(Type::Grant) => at(path, Grant::read(f).and_then(|g| w.record(&g))),
            Some(Type::Revocation) => at(path, Revocation::read(f).and_then(|r| w.revoke(&r))),
            _ => at(path, Err("this is neither a grant nor a revocation")),
        };
        if let Err(e) = change.and_then(|c| Ok(store.apply(&c)?)) {
            errors.push(e.to_string());
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n").into()) }
}

fn benchmarks(which: &[&str]) {
    let all: [(&str, fn()); 5] = [
        ("signatures", bench::signatures),
        ("messages", bench::messages),
        ("load", bench::load),
        ("sharing", bench::sharing),
        ("requests", bench::requests),
    ];
    for (_, f) in all.iter().filter(|(name, _)| which.is_empty() || which.contains(name)) {
        f();
        println!();
    }
}

/// Take an option and its value out of the arguments.
fn option<'a>(a: &mut Vec<&'a str>, name: &str) -> Result<Option<&'a str>, Failure> {
    let Some(i) = a.iter().position(|x| *x == name) else { return Ok(None) };
    a.remove(i);
    if i < a.len() { Ok(Some(a.remove(i))) } else { Err(format!("{name} needs a file").into()) }
}

/// Do what the arguments say. The result is what to print.
fn run(mut a: Vec<&str>) -> Result<String, Failure> {
    let (grant, store) = (option(&mut a, "--grant")?, option(&mut a, "--store")?);
    let fits = match a.first() {
        Some(&"sign") => true,
        Some(&("verify" | "evidence" | "grant" | "revoke")) => grant.is_none(),
        _ => grant.is_none() && store.is_none(),
    };
    if !fits {
        return Err(USAGE.into());
    }
    let mut out = String::new();
    match a[..] {
        ["keygen", algorithm, path] => out = hex(&make_key(algorithm, path)?) + "\n",
        ["authority", key] => out = hex(find_key(key)?.authority()) + "\n",
        ["authority", rule, ref members @ ..] => out = hex(&combined(rule, members)?) + "\n",
        ["sign", name, key, path, proof] => {
            let ((place, known), found) = (place(name, store, false)?, find_key(key)?);
            let known = store.is_none().then_some(&*known);
            let grant = grant.map(|g| usable(&place, known, g, &found)).transpose()?;
            let p = sign(&place.domain, key, &found, path)?;
            write(proof, &grant.map_or(Ok(p.clone()), |g| proofs::granted(&g, &p))?)?;
        }
        ["verify", name, who, path, proof] => {
            let (place, _) = place(name, store, false)?;
            let (who, digest, p) = (authority(who)?, digest(&place.domain, path)?, read(proof)?);
            let signers = at(proof, place.world().signers(&who, &digest, &p))?;
            out += "valid\n";
            signers.keys.iter().for_each(|k| out += &format!("signed by the {}\n", show::signer(k)));
            if signers.until < u64::MAX {
                out += &format!("with a grant until {}\n", show::time(signers.until));
            }
        }
        ["evidence", name, who, path, evidence] => {
            let (place, _) = place(name, store, false)?;
            let (who, message, e) = (authority(who)?, read(path)?, read(evidence)?);
            let shown = at(evidence, place.world().check_evidence(&who, &message, &e))?;
            out = format!("valid: message {} of stream {}\n", shown.position, shown.stream);
        }
        ["grant", name, key, who, until, path] => {
            let ((place, store), found, who) = (place(name, store, true)?, find_key(key)?, authority(who)?);
            let w = place.world();
            let end = at(until, time(until).filter(|t| *t >= w.now).ok_or("this is not a time that is still to come"))?;
            let grant = at(key, Grant::new(&w, &found, &who, w.now.saturating_sub(EARLIER), end))?;
            write(path, &grant.frame()?)?;
            store.apply(&at(path, w.record(&grant))?)?;
        }
        ["revoke", name, key, what, path] => {
            let ((place, store), found) = (place(name, store, true)?, find_key(key)?);
            let r = revocation(&place, key, &found, what)?;
            write(path, &r.frame()?)?;
            store.apply(&at(path, place.world().revoke(&r))?)?;
        }
        ["record", name, path, ref files @ ..] if !files.is_empty() => {
            let (place, store) = place(name, Some(path), true)?;
            record(&place, &store, files)?;
        }
        ["show", path] => {
            let content = read(path)?;
            let text = std::str::from_utf8(&content).ok().and_then(unhex);
            out = show::file(&text.unwrap_or(content));
        }
        ["keys", socket] => {
            Remote::keys(socket)?.iter().for_each(|(name, a)| out += &format!("{name} {}\n", hex(a)));
        }
        ["stat", socket] => out = Remote::counters(socket)?,
        ["bench", ref which @ ..] => benchmarks(which),
        _ => return Err(USAGE.into()),
    }
    Ok(out)
}

fn main() -> ExitCode {
    let a: Vec<String> = env::args().skip(1).collect();
    let result = run(a.iter().map(|s| &s[..]).collect());
    match result.and_then(|out| Ok(io::stdout().write_all(out.as_bytes())?)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
