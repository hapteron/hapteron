//! The two packages of algorithms understand each other.

use std::thread;

use hapteron::{numbers::*, *};
use hapteron_rustcrypto::Signature::SlhDsaSha2_128s;
use hapteron_system_tests::{domain, terms};

type Make = fn(i32, &[u8]) -> Option<Native>;

const SIGNATURES: [i32; 5] = [ML_DSA_44, ML_DSA_65, ML_DSA_87, ED25519, P256];
const HASHES: [i32; 3] = [SHA_256, SHA_384, SHA_512];
const SEALS: [i32; 4] = [HMAC_SHA_256_128, AES_256_GMAC, AES_256_GCM, CHACHA20_POLY1305];
const AGREEMENTS: [i32; 3] = [ML_KEM_768, ML_KEM_1024, X_WING];

fn both() -> [(Modules, Make); 2] {
    [
        (hapteron_awslc::modules(), hapteron_awslc::signer as Make),
        (hapteron_rustcrypto::modules(), hapteron_rustcrypto::signer),
    ]
}

#[test]
fn hashes_are_equal() {
    let [(a, _), (b, _)] = both();
    for id in HASHES {
        let (a, b) = (a.hash(Id::Number(id)).unwrap(), b.hash(Id::Number(id)).unwrap());
        assert_eq!(a.width(), b.width());
        for n in [0, 1, 55, 56, 64, 111, 112, 128, 255, 256, 257, 5000] {
            let data: Vec<u8> = (0..n).map(|i| i as u8).collect();
            let mut out = [[0; 64], [0; 64], [0; 64]];
            let w = a.width();
            a.run(&[&data], &mut out[0][..w]);
            b.run(&[&data[..n / 3], &[], &data[n / 3..]], &mut out[1][..w]);
            a.run(&[&data[..n / 3], &data[n / 3..]], &mut out[2][..w]);
            assert!(out[0] == out[1] && out[1] == out[2], "{id} with {n} bytes");
        }
    }
}

#[test]
fn signatures_are_accepted_by_the_other_package() {
    for id in SIGNATURES {
        for (generated, generate) in
            [hapteron_awslc::generate(id), hapteron_rustcrypto::generate(id)].iter().enumerate()
        {
            let private = generate.as_ref().unwrap();
            let names: Vec<_> =
                both().iter().map(|(_, make)| make(id, private).unwrap().authority().to_vec()).collect();
            assert_eq!(names[0], names[1], "{id}: the same private key, but another public key");
            for (signed, (_, make)) in both().iter().enumerate() {
                let signer = make(id, private).unwrap();
                for (checked, (modules, _)) in both().iter().enumerate() {
                    let d = domain(modules);
                    let w = World { modules, domain: &d, now: 0, memory: &Nothing };
                    let (s, other) = (d.statement(Kind::Message, b"yes"), d.statement(Kind::Message, b"no"));
                    let mut proof = signer.prove(&s).unwrap();
                    let context = (id, generated, signed, checked);
                    assert_eq!(w.verify(signer.authority(), &s.digest, &proof), Ok(()), "{context:?}");
                    assert_eq!(w.verify(signer.authority(), &other.digest, &proof), Err(Refusal::BadSignature));
                    let middle = proof.len() / 2;
                    proof[middle] ^= 1;
                    assert_eq!(w.verify(signer.authority(), &s.digest, &proof), Err(Refusal::BadSignature));
                    proof.truncate(middle);
                    assert_eq!(w.verify(signer.authority(), &s.digest, &proof), Err(Refusal::BadSignature));
                }
            }
        }
    }
}

#[test]
fn slh_dsa_works() {
    let private = hapteron_rustcrypto::generate(SLH_DSA_SHA2_128S).unwrap();
    let signer = hapteron_rustcrypto::signer(SLH_DSA_SHA2_128S, &private).unwrap();
    let modules = hapteron_rustcrypto::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
    let s = d.statement(Kind::Message, b"yes");
    let mut proof = signer.prove(&s).unwrap();
    assert_eq!(proof.len(), 1 + 7856);
    assert_eq!(w.verify(signer.authority(), &s.digest, &proof), Ok(()));
    proof[4000] ^= 1;
    assert_eq!(w.verify(signer.authority(), &s.digest, &proof), Err(Refusal::BadSignature));
}

/// With musl, the C library of Alpine, a thread has a stack of 128 KB, and Go calls the C interface from such threads. So this
/// has to be enough for everything that the C interface uses, and for wrong keys in both packages.
#[test]
fn threads_with_a_small_stack() {
    if cfg!(debug_assertions) {
        return; // without optimization, everything needs more
    }
    let work = || {
        for (_, make) in both() {
            assert!([&SIGNATURES[..], &[SLH_DSA_SHA2_128S]].concat().iter().all(|id| make(*id, b"wrong").is_none()));
        }
        let modules = hapteron_awslc::modules().with_key(Id::Number(SLH_DSA_SHA2_128S), SlhDsaSha2_128s);
        let d = domain(&modules);
        let w = World { modules: &modules, domain: &d, now: 0, memory: &Nothing };
        let s = d.statement(Kind::Message, b"yes");
        let slow = hapteron_rustcrypto::new_key(SLH_DSA_SHA2_128S);
        for signer in SIGNATURES.map(hapteron_awslc::new_key).into_iter().chain([slow]).map(Option::unwrap) {
            assert_eq!(w.verify(signer.authority(), &s.digest, &signer.prove(&s).unwrap()), Ok(()));
        }
        for id in AGREEMENTS {
            let agreement = modules.agreement(Id::Number(id)).unwrap();
            let (private, share) = agreement.invite().unwrap();
            let (secret, reply) = agreement.accept(&share).unwrap();
            assert_eq!(*agreement.finish(&private, &reply).unwrap(), *secret);
        }
    };
    thread::Builder::new().stack_size(128 << 10).spawn(work).unwrap().join().unwrap();
}

/// A source with one package and a reader with the other, for every seal and every agreement.
#[test]
fn streams_between_the_packages() {
    let private = hapteron_awslc::generate(ED25519).unwrap();
    for (a, (sends, make)) in both().iter().enumerate() {
        for (reads, _) in both().iter().skip(1 - a).step_by(2) {
            for (seal, agreement) in SEALS.iter().flat_map(|s| AGREEMENTS.map(|a| (*s, a))) {
                let me = make(ED25519, &private).unwrap();
                let (from, to) = (domain(sends), domain(reads));
                let here = World { modules: sends, domain: &from, now: 5, memory: &Nothing };
                let there = World { modules: reads, domain: &to, now: 5, memory: &Nothing };
                let offers = [(Id::Number(seal), Id::Number(agreement))];
                let nonce = hapteron_awslc::random();
                let invitation = Invitation::new(&there, Some(&me), 9, nonce, &offers).unwrap();
                let answer = Asked::read(&from, invitation.frame()).unwrap().accept(&here).unwrap();
                let (mut source, open) = Source::open(&here, &me, &terms(Order::Every, 100), Some(answer)).unwrap();
                let expect = Expect {
                    author: Author::Known(me.authority()),
                    me: Some(me.authority()),
                    invitation: Some(&invitation),
                    window: 100,
                };
                let mut reader = Reader::open(&there, &expect, &open).unwrap();
                assert_eq!(reader.conceals(), [AES_256_GCM, CHACHA20_POLY1305].contains(&seal));
                let messages: Vec<Vec<u8>> = (0..20usize).map(|i| vec![i as u8; i * 7]).collect();
                for (i, m) in messages.iter().enumerate() {
                    let mut frame = vec![0; m.len() + source.overhead()];
                    source.data(m, &mut frame).unwrap();
                    let hidden = m.len() < 8 || !frame.windows(8).any(|w| w == &m[..8]);
                    assert_eq!(hidden, m.len() < 8 || reader.conceals());
                    let last = frame.len() - 1;
                    frame[last] ^= 1;
                    assert!(matches!(reader.take(&there, &mut frame.clone()), Err(Refusal::BadTag)));
                    frame[last] ^= 1;
                    let Ok(Event::Message { position, content }) = reader.take(&there, &mut frame) else { panic!() };
                    assert_eq!((position, content), (i as u64, &m[..]));
                }
                let batch = source.cut(true).unwrap();
                let proof = me.prove(&batch.statement()).unwrap();
                let mut frame = source.checkpoint(&here, &batch, &proof).unwrap();
                let Ok(Event::Checkpoint(claim)) = reader.take(&there, &mut frame) else { panic!() };
                reader.settle(&there, std::slice::from_ref(&claim)).unwrap();
                assert!(reader.ended() && reader.proven() == 20);
                for (i, m) in messages.iter().enumerate() {
                    let evidence = batch.evidence(i as u64, &proof).unwrap();
                    assert_eq!(evidence, claim.evidence(i as u64).unwrap());
                    for w in [&here, &there] {
                        assert_eq!(w.check_evidence(me.authority(), m, &evidence).unwrap().position, i as u64);
                        assert!(w.check_evidence(me.authority(), b"other", &evidence).is_err());
                    }
                }
            }
        }
    }
}

/// The keys change every 2^20 messages. Messages in any order may jump over that.
#[test]
fn keys_rotate_alike() {
    let [(a, _), (b, _)] = both();
    for id in SEALS {
        let start = |m: &Modules| m.seal(Id::Number(id)).unwrap().start(b"secret", b"stream");
        let (mut a, mut b) = (start(&a), start(&b));
        for position in [0, 1, (1 << 20) - 1, 1 << 20, 3 << 20, 7, u64::MAX] {
            let mut plain = [7; 24 + 5 + 16];
            plain[16..24].copy_from_slice(&position.to_be_bytes());
            let mut frame = plain;
            a.seal(position, &mut frame);
            let mut other = frame;
            for i in 0..frame.len() {
                let mut changed = frame;
                changed[i] ^= 1;
                assert!(!b.open(position, &mut changed), "byte {i} is not covered");
            }
            assert!(b.open(position, &mut frame));
            assert_eq!(frame[..29], plain[..29]);
            b.seal(position, &mut frame);
            assert_eq!(frame, other);
            assert!(a.open(position, &mut other));
            let (mut x, mut y) = ([0; 16], [1; 16]);
            a.salt(position, &mut x);
            b.salt(position, &mut y);
            assert_eq!(x, y);
        }
    }
}

#[test]
fn wrong_shares_and_replies_are_refused() {
    for (modules, _) in both() {
        for id in AGREEMENTS {
            let agreement = modules.agreement(Id::Number(id)).unwrap();
            let (private, share) = agreement.invite().unwrap();
            let (secret, reply) = agreement.accept(&share).unwrap();
            assert_eq!(*agreement.finish(&private, &reply).unwrap(), *secret);
            assert!(agreement.accept(&share[1..]).is_none());
            assert!(agreement.finish(&private, &reply[1..]).is_none());
            let mut other = reply.clone();
            other[0] ^= 1;
            assert_ne!(agreement.finish(&private, &other).map(|s| s.to_vec()), Some(secret.to_vec()));
        }
        // a point of small order gives the same result to everybody, so it must not be used
        let x_wing = modules.agreement(Id::Number(X_WING)).unwrap();
        let (_, mut share) = x_wing.invite().unwrap();
        share[1184..].fill(0);
        assert!(x_wing.accept(&share).is_none());
    }
}
