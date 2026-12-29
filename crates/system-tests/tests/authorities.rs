//! Authorities made of several parts, algorithms that come and go, and signers that share one signature.

use hapteron::{numbers::*, *};
use hapteron_system_tests::{domain, key};

fn number(id: i32) -> Id<'static> {
    Id::Number(id)
}

fn boxed(s: impl Signer + 'static) -> Box<dyn Signer> {
    Box::new(s)
}

/// A signature algorithm that nobody but this file knows: one-time signatures from SHA-256 alone, after Lamport. The
/// public key is the hash of 512 hashes. A signature opens one of each pair and shows the hash of the other one.
mod lamport {
    use sha2::{Digest, Sha256};

    pub struct Lamport;

    fn hash(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    fn bit(message: &[u8], i: usize) -> usize {
        usize::from(hash(message)[i / 8] >> (i % 8) & 1)
    }

    fn secret(seed: &[u8; 32], i: usize, bit: usize) -> [u8; 32] {
        hash(&[&seed[..], &[i as u8, bit as u8]].concat())
    }

    pub fn public(seed: &[u8; 32]) -> [u8; 32] {
        hash(&(0..512).flat_map(|i| hash(&secret(seed, i / 2, i % 2))).collect::<Vec<_>>())
    }

    pub fn sign(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
        (0..256)
            .flat_map(|i| {
                let b = bit(message, i);
                [secret(seed, i, b), hash(&secret(seed, i, 1 - b))].concat()
            })
            .collect()
    }

    impl hapteron::Key for Lamport {
        fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
            let all: Vec<u8> = witness
                .chunks(64)
                .enumerate()
                .flat_map(|(i, pair)| {
                    let (opened, other) = pair.split_at(pair.len().min(32));
                    if bit(message, i % 256) == 0 {
                        [&hash(opened), other].concat()
                    } else {
                        [other, &hash(opened)].concat()
                    }
                })
                .collect();
            witness.len() == 64 * 256 && hash(&all) == params
        }
    }
}

const LAMPORT: Id<'static> = Id::Name(b"example.org/lamport");

fn lamport() -> Native {
    let seed = hapteron_awslc::random();
    Native::new(LAMPORT, &lamport::public(&seed), move |m| Some(lamport::sign(&seed, m))).unwrap()
}

/// The core was not changed for this algorithm. It works everywhere: alone, with others, in streams.
#[test]
fn an_algorithm_from_outside() {
    let without = hapteron_awslc::modules();
    let with = without.clone().with_key(LAMPORT, lamport::Lamport);
    let d = domain(&with);
    let w = World { modules: &with, domain: &d, now: 0, memory: &Nothing };
    let both = Group::all(vec![boxed(lamport()), boxed(key(ML_DSA_65))]).unwrap();
    let s = d.statement(Kind::Message, b"hello");
    let proof = both.prove(&s).unwrap();
    assert_eq!(w.verify(both.authority(), &s.digest, &proof), Ok(()));
    let old = World { modules: &without, ..w };
    assert_eq!(old.verify(both.authority(), &s.digest, &proof), Err(Refusal::UnknownModule));

    let author = lamport();
    let worker = key(ML_DSA_65);
    let t = Terms { signer: Some(worker.authority()), ..hapteron_system_tests::terms(Order::Every, 9) };
    let (mut source, open) = Source::open(&w, &author, &t, None).unwrap();
    let e = Expect { author: Author::Known(author.authority()), me: None, invitation: None, window: 9 };
    let mut reader = Reader::open(&w, &e, &open).unwrap();
    let mut frame = [0; 99];
    let n = source.data(b"hello", &mut frame).unwrap();
    reader.take(&w, &mut frame[..n]).unwrap();
    let batch = source.cut(true).unwrap();
    let mut f = source.checkpoint(&w, &batch, &worker.prove(&batch.statement()).unwrap()).unwrap();
    let Ok(Event::Checkpoint(c)) = reader.take(&w, &mut f) else { panic!() };
    reader.settle(&w, &[c]).unwrap();
    assert_eq!(reader.proven(), 1);
}

/// What happens on the day an algorithm is given up: one module is taken away, and nothing else has to change.
#[test]
fn an_algorithm_is_retired() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let s = d.statement(Kind::Message, b"m");
    let now = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
    let retired = modules.clone().without_key(number(P256));
    let later = World { modules: &retired, ..now };

    let classical = key(P256);
    let proof = classical.prove(&s).unwrap();
    assert_eq!(now.verify(classical.authority(), &s.digest, &proof), Ok(()));
    assert_eq!(later.verify(classical.authority(), &s.digest, &proof), Err(Refusal::UnknownModule));

    // two of which one is enough: whoever shows only the other one is not affected
    let (classical, new) = (key(P256), key(ML_DSA_65));
    let either = authority::any(&[classical.authority(), new.authority()]);
    let absent = Member::Absent(classical.authority().to_vec());
    let one = Group::threshold(1, vec![absent, Member::Present(boxed(new))]).unwrap();
    assert_eq!(one.authority(), either);
    let proof = one.prove(&s).unwrap();
    for w in [now, later] {
        assert_eq!(w.verify(&either, &s.digest, &proof), Ok(()));
    }
}

mod authority {
    pub fn any(among: &[&[u8]]) -> Vec<u8> {
        hapteron::any(among).unwrap()
    }
}

#[test]
fn several_signers() {
    let modules = hapteron_rustcrypto::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
    let s = d.statement(Kind::Message, b"m");
    let keys = [ML_DSA_44, ED25519, P256].map(key);
    let names: Vec<Vec<u8>> = keys.iter().map(|k| k.authority().to_vec()).collect();
    let all: Vec<&[u8]> = names.iter().map(|n| &n[..]).collect();
    let mut members: Vec<Member> = keys.into_iter().map(|k| Member::Present(boxed(k))).collect();
    members[1] = Member::Absent(names[1].clone());
    let two = Group::threshold(2, members).unwrap();
    let mut proof = two.prove(&s).unwrap();
    assert_eq!(w.verify(two.authority(), &s.digest, &proof), Ok(()));
    assert_eq!(w.verify(&threshold(3, &all).unwrap(), &s.digest, &proof), Err(Refusal::TooFew));
    *proof.last_mut().unwrap() ^= 1;
    let one_is_wrong = w.verify(&any(&all).unwrap(), &s.digest, &proof);
    assert_eq!(one_is_wrong, Err(Refusal::BadSignature), "whatever is shown has to be right");
    let nobody = vec![Member::Absent(names[0].clone()), Member::Absent(names[1].clone())];
    assert_eq!(Group::threshold(2, nobody).err(), Some(Refusal::TooFew));
    assert_eq!(threshold(0, &all), Err(Refusal::WrongForm));
    assert_eq!(threshold(4, &all), Err(Refusal::WrongForm));
}

/// An expensive key lets a cheap one sign for it for a while, and only checkpoints.
#[test]
fn a_key_for_one_purpose() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let mut registry = Registry::new();
    let main =
        hapteron_rustcrypto::signer(SLH_DSA_SHA2_128S, &hapteron_rustcrypto::generate(SLH_DSA_SHA2_128S).unwrap());
    let main = main.unwrap();
    let modules = modules.merge(hapteron_rustcrypto::modules());
    let worker = || Limited::to_kind(&d, number(SHA_256), Kind::Checkpoint, boxed(key(ED25519))).unwrap();
    let worker = worker();
    let name = worker.authority().to_vec();
    let office = World { modules: &modules, domain: &d, now: 10, memory: &Nothing };
    let grant = Grant::new(&office, &main, &name, 5, 15).unwrap();
    let other = Limited::to_kind(&d, number(SHA_256), Kind::Checkpoint, boxed(key(ED25519))).unwrap();
    assert_eq!(Delegate::new(&grant, boxed(other)).err(), Some(Refusal::OtherKey));
    let delegate = Delegate::new(&grant, boxed(worker)).unwrap();
    let (yes, no) = (d.statement(Kind::Checkpoint, b"c"), d.statement(Kind::Message, b"m"));
    assert_eq!(delegate.prove(&no).err(), Some(Refusal::NotAllowed));
    let proof = delegate.prove(&yes).unwrap();
    assert_eq!(delegate.authority(), main.authority());

    let at = |registry: &Registry, now, statement: &Statement<'_>, proof: &[u8]| {
        World { modules: &modules, domain: &d, now, memory: registry }.verify(
            main.authority(),
            &statement.digest,
            proof,
        )
    };
    assert_eq!(at(&registry, 10, &yes, &proof), Ok(()));
    assert_eq!(at(&registry, 4, &yes, &proof), Err(Refusal::NotNow));
    assert_eq!(at(&registry, 16, &yes, &proof), Err(Refusal::NotNow));
    assert_eq!(at(&registry, 10, &no, &proof), Err(Refusal::NotAllowed));
    let w = World { modules: &modules, domain: &d, now: 10, memory: &registry };
    assert_eq!(w.verify_direct(main.authority(), &yes.digest, &proof), Err(Refusal::NotDirect));

    // after the grant was recorded, the evidence of 7,857 bytes is not needed any more
    assert!(w.record(&Grant { until: 16, ..grant.clone() }).is_err());
    let learned = w.record(&grant).unwrap();
    assert!(registry.apply(&d, &learned));
    struct Same(Vec<u8>, Vec<u8>);
    impl Signer for Same {
        fn authority(&self) -> &[u8] {
            &self.0
        }
        fn prove(&self, _: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
            Ok(self.1.clone())
        }
    }
    let inner = proof[17 + 3 + name.len() + 3 + grant.evidence.len()..].to_vec();
    let short = Delegate::recorded(&d, &grant, boxed(Same(name.clone(), inner))).unwrap();
    let short = short.prove(&yes).unwrap();
    assert!(proof.len() > 7900 && short.len() < 200, "{} and {}", proof.len(), short.len());
    assert_eq!(at(&registry, 10, &yes, &short), Ok(()));
    assert_eq!(at(&Registry::new(), 10, &yes, &short), Err(Refusal::NotRecorded));

    // the grant is revoked, and stays revoked when the registry is built again from what was stored
    let request = Revocation::new(&d, &main, &grant.frame().unwrap()).unwrap();
    let w = World { modules: &modules, domain: &d, now: 10, memory: &registry };
    let change = w.revoke(&request).unwrap();
    registry.apply(&d, &change);
    let mut again = Registry::new();
    assert!(again.apply(&d, &change) && !again.apply(&d, &learned), "a revocation is never undone");
    for r in [&registry, &again] {
        assert_eq!(at(r, 10, &yes, &short), Err(Refusal::Revoked));
        assert_eq!(at(r, 10, &yes, &proof), Err(Refusal::Revoked));
        let w = World { modules: &modules, domain: &d, now: 10, memory: r };
        assert_eq!(w.check_grant(&grant), Err(Refusal::Revoked));
    }
}

#[test]
fn one_out_of_a_list() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
    let hash = modules.hash(number(SHA_384)).unwrap().clone();
    let member = key(ML_DSA_44);
    let names: Vec<Vec<u8>> = (0..5).map(|_| key(ED25519).authority().to_vec()).collect();
    let mut list: Vec<&[u8]> = names.iter().map(|n| &n[..]).collect();
    let name = member.authority().to_vec();
    list.insert(3, &name);
    let listed = Listed::new(&*hash, number(SHA_384), &list, boxed(member)).unwrap();
    assert_eq!(listed.authority().len(), 1 + 4 + 48, "however many there are");
    let s = d.statement(Kind::Message, b"m");
    let proof = listed.prove(&s).unwrap();
    assert_eq!(w.verify(listed.authority(), &s.digest, &proof), Ok(()));
    let shorter = Tree::new(&*hash, &list[..5]).root();
    let other = hapteron::list(number(SHA_384), &shorter).unwrap();
    assert_eq!(w.verify(&other, &s.digest, &proof), Err(Refusal::NotInList));
    assert_eq!(Listed::new(&*hash, number(SHA_384), &list, boxed(key(P256))).err(), Some(Refusal::NotInList));

    // a key that nobody sees before it is used
    let secret = key(P256);
    let name = secret.authority().to_vec();
    let sha = modules.hash(number(SHA_256)).unwrap().clone();
    let one = Listed::new(&*sha, number(SHA_256), &[&name], boxed(secret)).unwrap();
    assert_eq!(one.authority(), hidden(&d, number(SHA_256), &name).unwrap());
    assert_eq!(w.verify(one.authority(), &s.digest, &one.prove(&s).unwrap()), Ok(()));
}

#[test]
fn many_statements_with_one_signature() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
    let signer = Group::all(vec![boxed(key(ML_DSA_65)), boxed(key(P256))]).unwrap();
    for n in [1usize, 2, 3, 100] {
        let contents: Vec<Vec<u8>> = (0..n).map(|i| i.to_be_bytes().to_vec()).collect();
        let statements: Vec<_> = contents.iter().map(|c| d.statement(Kind::Message, c)).collect();
        let proofs = prove_all(&d, &signer, &statements).unwrap();
        let levels = n.next_power_of_two().ilog2() as usize;
        for (i, (s, p)) in statements.iter().zip(&proofs).enumerate() {
            assert_eq!(w.verify_direct(signer.authority(), &s.digest, p), Ok(()));
            assert!(p.len() <= 3309 + 64 + 1 + 1 + 1 + 6 + 6 + 32 * levels, "{n}: {}", p.len());
            let other = &statements[(i + 1) % n];
            assert!(n == 1 || w.verify(signer.authority(), &other.digest, p).is_err());
        }
    }
    assert!(prove_all(&d, &signer, &[]).unwrap().is_empty());
}

/// A signature for one place means nothing in another one, and nothing for another kind of statement.
#[test]
fn places_and_kinds_are_apart() {
    let modules = hapteron_awslc::modules();
    let sha = modules.hash(number(SHA_256)).unwrap();
    let names: [&[u8]; 4] = [b"", b"a", b"ab", b"a\x04"];
    let mut seen = std::collections::HashSet::new();
    for name in names {
        let d = Domain::new(sha.clone(), name).unwrap();
        assert_eq!(d.name(), name);
        for kind in 1..=8 {
            for content in [&b""[..], b"b", b"\x04b"] {
                assert!(seen.insert(d.statement(Kind::new(kind).unwrap(), content).digest));
            }
        }
    }
    assert!(Kind::new(0).is_none() && Kind::new(9).is_none());
}

/// The keys are somewhere else: the library says what has to be signed, and gets the proof.
#[test]
fn signatures_from_somewhere_else() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 5, memory: &Nothing };
    let signer = key(ML_DSA_44);
    for n in [1, 2, 7] {
        let contents: Vec<[u8; 1]> = (0..n).map(|i| [i]).collect();
        let statements: Vec<_> = contents.iter().map(|c| d.statement(Kind::Message, c)).collect();
        let bundle = Bundle::new(&d, &statements);
        let proofs = bundle.proofs(&signer.prove(&bundle.statement()).unwrap());
        assert_eq!(proofs.len(), statements.len());
        for (i, p) in proofs.iter().enumerate() {
            assert_eq!(w.verify(signer.authority(), &statements[i].digest, p), Ok(()));
            assert!(n == 1 || w.verify(signer.authority(), &statements[(i + 1) % n as usize].digest, p).is_err());
        }
    }

    let offers = [(Id::Number(AES_256_GCM), Id::Number(X_WING))];
    let i = Invitation::unsigned(&w, signer.authority(), 9, [3; 32], &offers).unwrap();
    assert!(i.frame().is_empty(), "there is nothing to send yet");
    let proof = signer.prove(&i.statement()).unwrap();
    let i = i.signed(&proof).unwrap();
    let asked = Asked::read(&d, i.frame()).unwrap();
    assert_eq!(asked.reader, Some(signer.authority()));
    assert!(asked.accept(&w).is_ok());
    let i = Invitation::unsigned(&w, signer.authority(), 9, [3; 32], &offers).unwrap().signed(&[]).unwrap();
    assert!(Asked::read(&d, i.frame()).unwrap().accept(&w).is_err());
}
