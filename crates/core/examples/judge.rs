//! Answers questions with this crate. `lean/Judge.lean` answers the same ones with the rules that the proofs are about,
//! and describes the format. All answers have to be equal.
//!
//! No real signatures are involved: a question lists those that are valid.

use std::{
    collections::{HashMap, HashSet},
    env, fs,
    sync::Arc,
};

use hapteron::{
    Agreement, Author, BEFORE, Cut, Domain, Event, Expect, Hash, Hashing, Id, Invitation, Key, Limit, Memory, Modules,
    Moment, Reader, Refusal, Seal, Sealing, Secret, Signer, Statement, Status, World, numbers,
};
use sha2::{Digest as _, Sha256};

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().into()
}

fn sized(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[1..], b].concat()
}

/// SHA-256, its first 20 bytes, or 48 bytes from two runs.
enum Test {
    Plain,
    Short,
    Wide,
}

impl Hash for Test {
    fn width(&self) -> usize {
        match self {
            Test::Plain => 32,
            Test::Short => 20,
            Test::Wide => 48,
        }
    }
    fn run(&self, parts: &[&[u8]], out: &mut [u8]) {
        match self {
            Test::Plain => out.copy_from_slice(&sha(parts)),
            Test::Short => out.copy_from_slice(&sha(parts)[..20]),
            Test::Wide => {
                out[..32].copy_from_slice(&sha(&[&[&[0][..]], parts].concat()));
                out[32..].copy_from_slice(&sha(&[&[&[1][..]], parts].concat())[..16]);
            }
        }
    }
    fn start(&self) -> Box<dyn Hashing> {
        unreachable!("no question has pieces")
    }
}

type Valid = Arc<HashSet<[u8; 32]>>;

/// A signature algorithm or a limit whose valid answers are listed.
struct Listed {
    name: Vec<u8>,
    valid: Valid,
}

impl Listed {
    fn has(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        self.valid.contains(&sha(&[&self.name, &sized(params), &sized(message), &sized(witness)]))
    }
}

impl Key for Listed {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        self.has(params, message, witness)
    }
}

impl Limit for Listed {
    fn allow(&self, _: &Moment<'_>, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        self.has(params, message, witness)
    }
}

/// Tags that are listed.
#[derive(Clone)]
struct Tags {
    len: usize,
    hides: bool,
    valid: Valid,
}

impl Seal for Tags {
    fn tag_len(&self) -> usize {
        self.len
    }
    fn conceals(&self) -> bool {
        self.hides
    }
    fn start(&self, _: &[u8], _: &[u8]) -> Box<dyn Sealing> {
        Box::new(self.clone())
    }
}

impl Sealing for Tags {
    fn seal(&mut self, _: u64, _: &mut [u8]) {
        unreachable!("only readers are judged")
    }
    fn open(&mut self, position: u64, frame: &mut [u8]) -> bool {
        let (before, rest) = frame.split_at_mut(BEFORE);
        let (content, tag) = rest.split_at_mut(rest.len() - self.len);
        let covers = sha(&[&position.to_be_bytes(), &sized(before), &sized(content), &sized(tag)]);
        if self.hides {
            content.iter_mut().for_each(|b| *b ^= 0x5a);
        }
        self.valid.contains(&covers)
    }
    fn salt(&mut self, position: u64, salt: &mut [u8; 16]) {
        salt.copy_from_slice(&sha(&[&position.to_be_bytes()])[..16]);
    }
}

struct Fixed;

impl Agreement for Fixed {
    fn invite(&self) -> Option<(Secret, Vec<u8>)> {
        Some((Vec::new().into(), Vec::new()))
    }
    fn accept(&self, _: &[u8]) -> Option<(Secret, Vec<u8>)> {
        unreachable!("only readers are judged")
    }
    fn finish(&self, _: &[u8], _: &[u8]) -> Option<Secret> {
        Some(Vec::new().into())
    }
}

/// A reader whose signature nobody looks at here.
struct Me(Vec<u8>);

impl Signer for Me {
    fn authority(&self) -> &[u8] {
        &self.0
    }
    fn prove(&self, _: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        Ok(Vec::new())
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    let digit = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    if s == "-" { Vec::new() } else { s.as_bytes().chunks(2).map(|c| digit(c[0]) << 4 | digit(c[1])).collect() }
}

fn items(s: &str) -> impl Iterator<Item = &str> {
    s.split(',').filter(|x| *x != "-")
}

fn pairs(s: &str) -> impl Iterator<Item = (Vec<u8>, &str)> {
    items(s).map(|x| x.split_once(':').expect("a pair")).map(|(k, v)| (unhex(k), v))
}

struct Listing {
    epochs: HashMap<Vec<u8>, u64>,
    statuses: HashMap<Vec<u8>, Status>,
    known: HashMap<Vec<u8>, Vec<u8>>,
    version: u64,
}

impl Memory for Listing {
    fn epoch(&self, authority: &[u8]) -> u64 {
        self.epochs.get(authority).copied().unwrap_or(0)
    }
    fn status(&self, digest: &[u8]) -> Status {
        self.statuses.get(digest).copied().unwrap_or_default()
    }
    fn known(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.known.get(id).cloned()
    }
    fn version(&self) -> Option<u64> {
        Some(self.version)
    }
}

/// The fields that every question has in common.
struct Place {
    modules: Modules,
    domain: Domain,
    now: u64,
    memory: Listing,
    valid: Valid,
}

impl Place {
    fn new(f: &[&str]) -> Self {
        let [digest, domain, now, epochs, statuses, known, valid] = f else { panic!("fields are missing") };
        let valid: Valid = Arc::new(items(valid).map(|x| unhex(x).try_into().expect("32 bytes")).collect());
        let mut modules = Modules::new()
            .with_hash(Id::Number(numbers::SHA_256), Test::Plain)
            .with_hash(Id::Name(b"short"), Test::Short)
            .with_hash(Id::Name(b"wide"), Test::Wide)
            .with_limit(Id::Name(b"limit"), Listed { name: b"\0\0\0\0\x05limit".to_vec(), valid: valid.clone() })
            .with_key(Id::Name(b"key"), Listed { name: b"\0\0\0\0\x03key".to_vec(), valid: valid.clone() })
            .with_usual_limits();
        use numbers::*;
        for n in [P256, ED25519, ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S] {
            modules = modules.with_key(Id::Number(n), Listed { name: n.to_be_bytes().to_vec(), valid: valid.clone() });
        }
        let hash = match *digest {
            "sha256" => modules.hash(Id::Number(SHA_256)),
            name => modules.hash(Id::Name(name.as_bytes())),
        };
        let status = |s: &str| if s == "1" { Status::Recorded } else { Status::Revoked };
        Place {
            domain: Domain::new(hash.expect("known").clone(), &unhex(domain)).expect("a domain"),
            now: now.parse().expect("a time"),
            memory: Listing {
                epochs: pairs(epochs).map(|(k, v)| (k, v.parse().expect("an epoch"))).collect(),
                statuses: pairs(statuses).map(|(k, v)| (k, status(v))).collect(),
                known: pairs(known).map(|(k, v)| (k, unhex(v))).collect(),
                version: 0,
            },
            modules,
            valid,
        }
    }

    fn world(&self) -> World<'_> {
        World { modules: &self.modules, domain: &self.domain, now: self.now, memory: &self.memory }
    }
}

fn stream(mut p: Place, authority: &[u8], me: &str, invitation: &str, tag: &str, frames: &str) -> String {
    if tag != "-" {
        let tags = Tags {
            len: tag.trim_end_matches('+').parse().expect("a length"),
            hides: tag.ends_with('+'),
            valid: p.valid.clone(),
        };
        p.modules = p.modules.with_seal(Id::Name(b"tag"), tags).with_agreement(Id::Name(b"fixed"), Fixed);
    }
    let me = (me != "-").then(|| Me(unhex(me)));
    // An invitation that has ended cannot be made any more, but whether it has does not matter to a reader.
    let begin = World { now: 0, ..p.world() };
    let invitation = (invitation != "-").then(|| {
        let content = unhex(invitation);
        let mut c = Cut::new(&content);
        let nonce = c.take(32).unwrap().try_into().unwrap();
        let (until, reader) = (c.number(8).unwrap(), c.sized().unwrap().to_vec());
        let offers = [(Id::Name(b"tag"), Id::Name(b"fixed"))];
        let offers = &offers[..c.number(1).unwrap() as usize];
        let reader = (!reader.is_empty()).then_some(Me(reader));
        let i = Invitation::new(&begin, reader.as_ref().map(|r| r as _), until, nonce, offers).unwrap();
        assert_eq!(*i.digest(), p.domain.statement(hapteron::Kind::Invite, &content).digest);
        i
    });
    let expect = Expect {
        author: Author::Known(authority),
        me: me.as_ref().map(|m| &m.0[..]),
        invitation: invitation.as_ref(),
        window: u32::MAX,
    };
    let mut reader = None;
    let mut answer = String::new();
    for f in items(frames) {
        // What changes in the world for all frames that follow. The bytes of a frame have an even number of digits.
        let (first, rest) = f.split_at(1);
        if f.len() % 2 == 1 || first == "t" || first == "r" {
            match first {
                "t" => p.now = rest.parse().expect("a time"),
                "r" => drop(p.memory.statuses.insert(unhex(rest), Status::Revoked)),
                "e" => *p.memory.epochs.entry(unhex(rest)).or_default() += 1,
                other => panic!("what is {other}?"),
            }
            p.memory.version += u64::from(first != "t");
            continue;
        }
        let (world, mut frame) = (p.world(), unhex(f));
        let fine = if answer.is_empty() {
            reader = Reader::open(&world, &expect, &frame).ok();
            reader.is_some()
        } else {
            reader.as_mut().is_some_and(|r| match r.take(&world, &mut frame) {
                Ok(Event::Checkpoint(claim)) => r.settle(&world, &[claim]).is_ok(),
                other => other.is_ok(),
            })
        };
        answer.push(if fine { '1' } else { '0' });
    }
    answer
}

pub fn answer(line: &str) -> String {
    let f: Vec<&str> = line.split(' ').collect();
    match f[0] {
        "proof" => {
            let (p, rest) = (Place::new(&f[2..9]), &f[9..]);
            let (authority, message, proof) = (unhex(rest[0]), unhex(rest[1]), unhex(rest[2]));
            let w = p.world();
            let result = if f[1] == "1" {
                w.verify_direct(&authority, &message, &proof)
            } else {
                w.verify(&authority, &message, &proof)
            };
            u8::from(result.is_ok()).to_string()
        }
        "signers" => {
            let (p, rest) = (Place::new(&f[1..8]), &f[8..]);
            match p.world().signers(&unhex(rest[0]), &unhex(rest[1]), &unhex(rest[2])) {
                Ok(s) => s.keys.iter().map(|k| hex(k)).collect::<Vec<_>>().join(","),
                Err(_) => "-".into(),
            }
        }
        "evidence" => {
            let (p, rest) = (Place::new(&f[1..8]), &f[8..]);
            let shown = unhex(rest[2]);
            let result = p.world().check_evidence(&unhex(rest[0]), &unhex(rest[1]), &shown);
            result.map_or("-".into(), |s| s.position.to_string())
        }
        "stream" => stream(Place::new(&f[1..8]), &unhex(f[8]), f[9], f[10], f[11], f[12]),
        other => panic!("what is {other}?"),
    }
}

fn main() {
    let file = env::args().nth(1).expect("usage: judge <file>");
    for line in fs::read_to_string(file).expect("a readable file").lines() {
        println!("{}", answer(line));
    }
}
