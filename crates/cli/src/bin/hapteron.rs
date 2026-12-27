//! Keys, proofs and measurements on the command line.

use std::{
    env, fs,
    io::{self, Read, Write},
    path::Path,
    process::ExitCode,
};

use hapteron::{Kind, Nothing, Signer, World};
use hapteron_cli::{Failure, bench, domain, find_signer, hex, make_key, modules, show, unhex};
use hapteron_engine::{Remote, clock};

const USAGE: &str = "\
hapteron keygen ALGORITHM KEYFILE              make a private key and print its authority
hapteron authority KEY                         print the authority of a key
hapteron authority all|any|NUMBER AUTHORITY…   combine several: all of them, any of them, or at least so many
hapteron sign DOMAIN KEY FILE PROOF            prove that KEY authorised the content of FILE, and write the proof
hapteron verify DOMAIN AUTHORITY FILE PROOF    check that
hapteron evidence DOMAIN AUTHORITY FILE EVIDENCE   check that the content of FILE was a message of a stream
hapteron show FILE                             say what an authority or a frame contains
hapteron keys SOCKET                           the keys that a hapterond keeps
hapteron stat SOCKET                           its counters
hapteron bench [signatures|messages|load|sharing|requests]

ALGORITHM is ml-dsa-44, ml-dsa-65, ml-dsa-87, slh-dsa-sha2-128s, ed25519 or p-256.
KEY is a file from keygen, or SOCKET#NAME for a key that a hapterond keeps.
AUTHORITY is what keygen prints, or a file with it.
FILE can be - for the standard input. DOMAIN is a name for the place where the proof counts.";

fn read(path: &str) -> Result<Vec<u8>, Failure> {
    let mut b = Vec::new();
    if path == "-" {
        io::stdin().read_to_end(&mut b)?;
    } else {
        b = fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    }
    Ok(b)
}

fn authority(text: &str) -> Result<Vec<u8>, Failure> {
    let content = if Path::new(text).is_file() { fs::read_to_string(text)? } else { text.into() };
    unhex(&content).ok_or_else(|| format!("{text} is not an authority").into())
}

fn combined(rule: &str, members: &[&str]) -> Result<Vec<u8>, Failure> {
    let members = members.iter().map(|m| authority(m)).collect::<Result<Vec<_>, _>>()?;
    let names: Vec<&[u8]> = members.iter().map(|m| &m[..]).collect();
    Ok(match rule {
        "all" => hapteron::all(&names)?,
        "any" => hapteron::any(&names)?,
        n => hapteron::threshold(n.parse()?, &names)?,
    })
}

fn run(a: &[&str]) -> Result<(), Failure> {
    let modules = modules();
    let mut out = io::stdout().lock();
    match a {
        ["keygen", algorithm, path] => writeln!(out, "{}", hex(&make_key(algorithm, Path::new(path))?))?,
        ["authority", key] => writeln!(out, "{}", hex(find_signer(key)?.authority()))?,
        ["authority", rule, members @ ..] => writeln!(out, "{}", hex(&combined(rule, members)?))?,
        ["sign", place, key, path, proof] => {
            let signer: Box<dyn Signer> = find_signer(key)?;
            let content = read(path)?;
            let p = signer.prove(&domain(place).statement(Kind::Message, &content))?;
            fs::write(proof, p)?;
        }
        ["verify", place, who, path, proof] => {
            let d = domain(place);
            let w = World { modules: &modules, domain: &d, now: clock(), memory: &Nothing };
            let content = read(path)?;
            w.verify(&authority(who)?, &d.statement(Kind::Message, &content).digest, &fs::read(proof)?)?;
            writeln!(out, "valid")?;
        }
        ["evidence", place, who, path, evidence] => {
            let d = domain(place);
            let w = World { modules: &modules, domain: &d, now: clock(), memory: &Nothing };
            let evidence = fs::read(evidence)?;
            let shown = w.check_evidence(&authority(who)?, &read(path)?, &evidence)?;
            writeln!(out, "valid: message {} of stream {}", shown.position, shown.stream)?;
        }
        ["show", path] => {
            let b = read(path)?;
            let text = std::str::from_utf8(&b).ok().and_then(unhex);
            let b = text.unwrap_or(b);
            write!(out, "{}", show::frame(&b).unwrap_or_else(|_| show::authority(&b)))?;
        }
        ["keys", socket] => {
            for (name, a) in Remote::keys(socket)? {
                writeln!(out, "{name} {}", hex(&a))?;
            }
        }
        ["stat", socket] => write!(out, "{}", Remote::counters(socket)?)?,
        ["bench", which @ ..] => {
            drop(out);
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
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() -> ExitCode {
    let a: Vec<String> = env::args().skip(1).collect();
    match run(&a.iter().map(|s| &s[..]).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
