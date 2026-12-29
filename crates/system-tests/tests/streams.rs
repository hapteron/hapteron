//! The four kinds of streams, from the opening to the end, and what readers refuse.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering::Relaxed},
};

use hapteron::{numbers::*, *};
use hapteron_system_tests::{domain, key, terms};

/// Everything that a test needs: a place, a source with its key, and a reader with its key.
struct Place {
    modules: Modules,
    domain: Domain,
    registry: Registry,
    now: u64,
    author: Native,
    me: Native,
}

fn place() -> Place {
    let modules = hapteron_awslc::modules();
    Place {
        domain: domain(&modules),
        modules,
        registry: Registry::new(),
        now: 10,
        author: key(ML_DSA_65),
        me: key(ED25519),
    }
}

impl Place {
    fn world(&self) -> World<'_> {
        World { modules: &self.modules, domain: &self.domain, now: self.now, memory: &self.registry }
    }

    fn invite(&self, seal: i32) -> Invitation {
        let offers = [(Id::Number(seal), Id::Number(X_WING))];
        Invitation::new(&self.world(), Some(&self.me), 20, hapteron_awslc::random(), &offers).unwrap()
    }

    fn accept(&self, invitation: &Invitation) -> Answer {
        Asked::read(&self.domain, invitation.frame()).unwrap().accept(&self.world()).unwrap()
    }

    fn expect<'a>(&'a self, invitation: Option<&'a Invitation>) -> Expect<'a> {
        Expect {
            author: Author::Known(self.author.authority()),
            me: Some(self.me.authority()),
            invitation,
            window: 1000,
        }
    }

    /// A stream with a key.
    fn sealed(&self, seal: i32, terms: &Terms<'_>) -> (Source, Reader) {
        let invitation = self.invite(seal);
        let (source, open) = Source::open(&self.world(), &self.author, terms, Some(self.accept(&invitation))).unwrap();
        (source, Reader::open(&self.world(), &self.expect(Some(&invitation)), &open).unwrap())
    }

    /// A stream that everybody can read.
    fn public(&self, terms: &Terms<'_>) -> (Source, Reader) {
        let (source, open) = Source::open(&self.world(), &self.author, terms, None).unwrap();
        (source, Reader::open(&self.world(), &self.expect(None), &open).unwrap())
    }

    fn sign(&self, source: &mut Source, last: bool) -> (Batch, Vec<u8>) {
        let batch = source.cut(last).unwrap();
        let proof = self.author.prove(&batch.statement()).unwrap();
        (batch, proof)
    }

    fn send(&self, source: &mut Source, (batch, proof): &(Batch, Vec<u8>)) -> Vec<u8> {
        source.checkpoint(&self.world(), batch, proof).unwrap()
    }

    /// The frame of a new checkpoint.
    fn checkpoint(&self, source: &mut Source, last: bool) -> Vec<u8> {
        let signed = self.sign(source, last);
        self.send(source, &signed)
    }
}

fn data(source: &mut Source, m: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; m.len() + source.overhead()];
    let n = source.data(m, &mut frame).unwrap();
    assert_eq!(n, frame.len());
    frame
}

/// The position and the message, or the reason why there is none.
fn read(reader: &mut Reader, world: &World<'_>, frame: &[u8]) -> Result<(u64, Vec<u8>), Refusal> {
    match reader.take(world, &mut frame.to_vec())? {
        Event::Message { position, content } | Event::Unproven { position, content } => {
            Ok((position, content.to_vec()))
        }
        Event::Checkpoint(_) => panic!("a checkpoint"),
        Event::End => panic!("the end"),
    }
}

fn claim(reader: &mut Reader, world: &World<'_>, frame: &[u8]) -> Result<Box<Claim>, Refusal> {
    match reader.take(world, &mut frame.to_vec())? {
        Event::Checkpoint(c) => Ok(c),
        _ => panic!("not a checkpoint"),
    }
}

#[test]
fn in_order_with_a_key() {
    let p = place();
    for seal in [HMAC_SHA_256_128, AES_256_GCM] {
        let (mut source, mut reader) = p.sealed(seal, &terms(Order::Every, 0));
        let frames: Vec<_> = (0..5u8).map(|i| data(&mut source, &[i; 9])).collect();
        assert_eq!(frames[0].len(), 9 + 40, "24 bytes in front and a tag of 16");
        assert_eq!(read(&mut reader, &p.world(), &frames[1]), Err(Refusal::OutOfOrder));
        assert_eq!(read(&mut reader, &p.world(), &frames[0]), Ok((0, vec![0; 9])));
        assert_eq!(read(&mut reader, &p.world(), &frames[0]), Err(Refusal::Repeated));
        for i in 0..frames[1].len() {
            let mut changed = frames[1].clone();
            changed[i] ^= 4;
            assert!(read(&mut reader, &p.world(), &changed).is_err(), "byte {i}");
        }
        for (i, f) in frames.iter().enumerate().skip(1) {
            assert_eq!(read(&mut reader, &p.world(), f), Ok((i as u64, vec![i as u8; 9])));
        }
        assert_eq!(source.cut(false).err(), Some(Refusal::NotThisKind), "there are no checkpoints");
        let mut end = vec![0; source.overhead()];
        source.end(&mut end).unwrap();
        assert!(matches!(reader.take(&p.world(), &mut end), Ok(Event::End)));
        assert!(reader.ended());
        assert_eq!(source.data(b"more", &mut [0; 99]), Err(Refusal::Ended));
    }
}

#[test]
fn in_order_for_everybody() {
    let p = place();
    let (mut source, mut reader) = p.public(&terms(Order::Every, 5));
    let frames: Vec<_> = (0..4u8).map(|i| data(&mut source, &[i])).collect();
    for f in &frames[..3] {
        assert!(matches!(reader.take(&p.world(), &mut f.clone()), Ok(Event::Unproven { .. })));
    }
    let signed = p.sign(&mut source, false);

    // The source goes on while the checkpoint is being signed, but not for ever.
    let later = data(&mut source, b"later");
    assert_eq!((source.waiting(), source.room()), (1, Some(0)));
    assert_eq!(source.data(b"more", &mut [0; 99]), Err(Refusal::CheckpointDue));
    let frame = p.send(&mut source, &signed);
    assert_eq!(source.room(), Some(4));
    assert_eq!(source.checkpoint(&p.world(), &signed.0, &signed.1), Err(Refusal::OutOfOrder), "was sent before");
    assert_eq!(claim(&mut reader, &p.world(), &frame).err(), Some(Refusal::OtherHistory), "one message is missing");
    read(&mut reader, &p.world(), &frames[3]).unwrap();
    read(&mut reader, &p.world(), &later).unwrap();
    let mut early = data(&mut source, b"early");
    let c = claim(&mut reader, &p.world(), &frame).unwrap();
    assert_eq!(reader.proven(), 0);
    reader.settle(&p.world(), &[c]).unwrap();
    assert_eq!(reader.proven(), 4);
    assert!(reader.take(&p.world(), &mut early).is_ok());
    assert_eq!(claim(&mut reader, &p.world(), &frame).err(), Some(Refusal::Repeated));

    let c = claim(&mut reader, &p.world(), &p.checkpoint(&mut source, true)).unwrap();
    assert!(c.last() && !reader.ended(), "the signature is not checked yet");
    reader.settle(&p.world(), &[c]).unwrap();
    assert!(reader.ended() && reader.proven() == 6);
    assert_eq!(read(&mut reader, &p.world(), &later), Err(Refusal::Ended));
}

/// Somebody changes a message on its way to a reader without a key. The next checkpoint shows it.
#[test]
fn a_changed_message_is_never_proven() {
    let p = place();
    let (mut source, mut reader) = p.public(&terms(Order::Every, 9));
    let mut frame = data(&mut source, b"pay 1");
    *frame.last_mut().unwrap() = b'9';
    assert_eq!(read(&mut reader, &p.world(), &frame).unwrap().1, b"pay 9");
    let frame = p.checkpoint(&mut source, false);
    assert_eq!(claim(&mut reader, &p.world(), &frame).err(), Some(Refusal::OtherHistory));
    assert_eq!(reader.proven(), 0);
}

struct Counted(Arc<AtomicUsize>);

impl Key for Counted {
    fn check(&self, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        self.0.fetch_add(1, Relaxed);
        hapteron_awslc::Signature::MlDsa65.check(params, message, witness)
    }
}

/// A reader that fell behind checks only the newest signature.
#[test]
fn one_signature_covers_the_backlog() {
    let mut p = place();
    let checks = Arc::new(AtomicUsize::new(0));
    p.modules = p.modules.with_key(Id::Number(ML_DSA_65), Counted(checks.clone()));
    let (mut source, mut reader) = p.public(&terms(Order::Every, 50));
    let mut claims = Vec::new();
    for round in 0..10u8 {
        for i in 0..20u8 {
            read(&mut reader, &p.world(), &data(&mut source, &[round, i])).unwrap();
        }
        claims.push(claim(&mut reader, &p.world(), &p.checkpoint(&mut source, false)).unwrap());
    }
    checks.store(0, Relaxed);
    reader.settle(&p.world(), &claims).unwrap();
    assert_eq!((reader.proven(), checks.load(Relaxed)), (200, 1));
    assert_eq!(reader.settle(&p.world(), &claims[..1]), Ok(()), "known already");

    // each of the older ones is good evidence as well
    let evidence = claims[3].evidence(77).unwrap();
    assert_eq!(p.world().check_evidence(p.author.authority(), &[3, 17], &evidence).unwrap().position, 77);
    assert!(p.world().check_evidence(p.author.authority(), &[3, 18], &evidence).is_err());
}

/// Checkpoints with a wrong signature leave no trace, even if later ones were built on them.
#[test]
fn a_bad_signature_is_forgotten() {
    let p = place();
    let (mut source, mut reader) = p.public(&terms(Order::Every, 50));
    let mut checkpoints = Vec::new();
    for i in 0..3u8 {
        read(&mut reader, &p.world(), &data(&mut source, &[i])).unwrap();
        let good = p.checkpoint(&mut source, false);
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        checkpoints.push((good, bad));
    }
    let bad: Vec<_> = checkpoints.iter().map(|(_, bad)| claim(&mut reader, &p.world(), bad).unwrap()).collect();
    assert_eq!(reader.settle(&p.world(), &bad), Err(Refusal::BadSignature));
    assert_eq!(reader.proven(), 0);
    let mixed = [
        claim(&mut reader, &p.world(), &checkpoints[0].0).unwrap(),
        claim(&mut reader, &p.world(), &checkpoints[1].0).unwrap(),
        claim(&mut reader, &p.world(), &checkpoints[2].1).unwrap(),
    ];
    assert_eq!(reader.settle(&p.world(), &mixed), Err(Refusal::BadSignature));
    assert_eq!(reader.proven(), 2, "the two good ones count");
    let last = claim(&mut reader, &p.world(), &checkpoints[2].0).unwrap();
    assert_eq!((reader.settle(&p.world(), &[last]), reader.proven()), (Ok(()), 3));
}

/// Another thread checks signatures while the reader goes on.
#[test]
fn signatures_in_another_thread() {
    let p = place();
    let (mut source, mut reader) = p.sealed(AES_256_GMAC, &terms(Order::Every, 1000));
    let (to_check, claims) = std::sync::mpsc::channel::<Box<Claim>>();
    let (done, checked) = std::sync::mpsc::channel();
    std::thread::scope(|s| {
        let world = p.world();
        s.spawn(move || {
            while let Ok(first) = claims.recv() {
                let waiting: Vec<_> = std::iter::once(first).chain(claims.try_iter()).collect();
                done.send(check(&world, &waiting)).unwrap();
            }
        });
        for i in 0..2000u32 {
            read(&mut reader, &p.world(), &data(&mut source, &i.to_be_bytes())).unwrap();
            if i % 40 == 39 {
                let c = claim(&mut reader, &p.world(), &p.checkpoint(&mut source, false)).unwrap();
                to_check.send(c).unwrap();
            }
            checked.try_iter().for_each(|x| reader.learn(&x).unwrap());
        }
        drop(to_check);
        checked.iter().for_each(|x| reader.learn(&x).unwrap());
    });
    assert_eq!(reader.proven(), 2000);
}

#[test]
fn any_order_with_a_key() {
    let p = place();
    let (mut source, mut reader) = p.sealed(CHACHA20_POLY1305, &terms(Order::Any, 0));
    let frames: Vec<_> = (0..5000u32).map(|i| data(&mut source, &i.to_be_bytes())).collect();
    for i in [5usize, 3, 4, 70, 7, 69, 8, 1030, 9, 1029, 1028, 1033, 10, 1034] {
        assert_eq!(read(&mut reader, &p.world(), &frames[i]), Ok((i as u64, (i as u32).to_be_bytes().to_vec())));
        assert_eq!(read(&mut reader, &p.world(), &frames[i]), Err(Refusal::Repeated));
    }
    assert_eq!(read(&mut reader, &p.world(), &frames[6]), Err(Refusal::TooLate));
    read(&mut reader, &p.world(), &frames[4999]).unwrap();
    read(&mut reader, &p.world(), &frames[4999 - 1023]).unwrap();
    assert_eq!(read(&mut reader, &p.world(), &frames[4999 - 1024]), Err(Refusal::TooLate));
    let mut end = vec![0; source.overhead()];
    source.end(&mut end).unwrap();
    assert!(matches!(reader.take(&p.world(), &mut end), Ok(Event::End)));
    read(&mut reader, &p.world(), &frames[4998]).unwrap(); // was on its way before the end
}

#[test]
fn any_order_for_everybody() {
    let p = place();
    let (mut source, mut reader) = p.public(&terms(Order::Any, 100));
    let messages: Vec<Vec<u8>> = (0..13u8).map(|i| vec![i; i.into()]).collect();
    for m in &messages {
        source.add(m).unwrap();
    }
    assert_eq!(source.data(b"x", &mut [0; 99]), Err(Refusal::NotThisKind));
    let signed = p.sign(&mut source, false);
    let frame = p.send(&mut source, &signed);
    let (batch, proof) = signed;
    let mut out = [0; 999];
    let frames: Vec<Vec<u8>> = (0..13usize)
        .map(|i| {
            let n = batch.data(i as u64, &messages[i], &mut out).unwrap();
            assert!(n <= messages[i].len() + batch.overhead());
            out[..n].to_vec()
        })
        .collect();
    assert_eq!(read(&mut reader, &p.world(), &frames[4]), Err(Refusal::NoCheckpoint));
    let c = claim(&mut reader, &p.world(), &frame).unwrap();
    assert_eq!(read(&mut reader, &p.world(), &frames[4]), Err(Refusal::NoCheckpoint), "not checked yet");
    reader.settle(&p.world(), std::slice::from_ref(&c)).unwrap();
    for i in [12usize, 0, 4, 11] {
        assert_eq!(read(&mut reader, &p.world(), &frames[i]), Ok((i as u64, messages[i].clone())));
        assert_eq!(read(&mut reader, &p.world(), &frames[i]), Err(Refusal::Repeated));
        let evidence = c.evidence_from(&frames[i]).unwrap();
        assert_eq!(evidence, batch.evidence(i as u64, &proof).unwrap());
        let shown = p.world().check_evidence(p.author.authority(), &messages[i], &evidence).unwrap();
        assert_eq!((shown.position, shown.stream), (i as u64, *source.stream()));
    }
    let mut changed = frames[5].clone();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(read(&mut reader, &p.world(), &changed), Err(Refusal::NotInList));
    read(&mut reader, &p.world(), &frames[5]).unwrap();

    // only the eight newest checkpoints are kept
    for i in 0..8u8 {
        source.add(&[i]).unwrap();
        let c = claim(&mut reader, &p.world(), &p.checkpoint(&mut source, false)).unwrap();
        reader.settle(&p.world(), &[c]).unwrap();
    }
    assert_eq!(read(&mut reader, &p.world(), &frames[6]), Err(Refusal::TooLate));
}

#[test]
fn a_stream_ends_when_its_author_says_so() {
    for everything in [false, true] {
        let mut p = place();
        let (mut source, mut reader) = p.sealed(HMAC_SHA_256_128, &terms(Order::Every, 9));
        read(&mut reader, &p.world(), &data(&mut source, b"1")).unwrap();
        let (batch, proof) = p.sign(&mut source, false);
        let evidence = batch.evidence(0, &proof).unwrap();
        assert!(p.world().check_evidence(p.author.authority(), b"1", &evidence).is_ok());

        let author = p.author.authority().to_vec();
        let request = if everything {
            Revocation::all(&p.world(), &p.author).unwrap()
        } else {
            // whoever has no longer the first frame can use the statement
            let content = source.statement().content.to_vec();
            let r = Revocation { author: author.clone(), kind: Kind::Open, content, evidence: Vec::new() };
            let (kind, request) = r.request(&p.domain);
            Revocation { evidence: p.author.prove(&p.domain.statement(kind, &request)).unwrap(), ..r }
        };
        let (kind, content) = request.request(&p.domain);
        let by_a_stranger = key(ED25519).prove(&p.domain.statement(kind, &content)).unwrap();
        assert!(p.world().revoke(&Revocation { evidence: by_a_stranger, ..request.clone() }).is_err());
        let change = p.world().revoke(&request).unwrap();
        assert!(p.registry.apply(&p.domain, &change) && !p.registry.apply(&p.domain, &change), "new only once");

        let why = if everything { Refusal::OldEpoch } else { Refusal::Revoked };
        assert_eq!(read(&mut reader, &p.world(), &data(&mut source, b"2")), Err(why));
        assert_eq!(p.world().check_evidence(&author, b"1", &evidence).err(), Some(why));
        p.public(&terms(Order::Every, 9)); // the author can open new ones
    }
}

#[test]
fn a_stream_counts_only_in_its_time() {
    let mut p = place();
    let mut t = terms(Order::Every, 9);
    (t.since, t.until) = (5, 15);
    let (mut source, open) = Source::open(&p.world(), &p.author, &t, None).unwrap();
    let mut reader = Reader::open(&p.world(), &p.expect(None), &open).unwrap();
    for (now, fine) in [(4, false), (5, true), (15, true), (16, false)] {
        p.now = now;
        assert_eq!(Reader::open(&p.world(), &p.expect(None), &open).is_ok(), fine);
        let f = data(&mut source, b"x");
        assert_eq!(read(&mut reader, &p.world(), &f).err() == Some(Refusal::NotNow), !fine);
        if !fine {
            p.now = 10;
            read(&mut reader, &p.world(), &f).unwrap();
        }
    }
}

#[test]
fn a_reader_takes_only_what_it_expects() {
    let p = place();
    let (invitation, other) = (p.invite(AES_256_GCM), p.invite(AES_256_GCM));
    let t = terms(Order::Every, 9);
    let w = p.world();
    let open = Source::open(&w, &p.author, &t, Some(p.accept(&invitation))).unwrap().1;
    let why = |e: Expect<'_>, f: &[u8]| Reader::open(&w, &e, f).err();
    let good = p.expect(Some(&invitation));
    assert_eq!(why(good, &open), None);
    assert_eq!(why(p.expect(Some(&other)), &open), Some(Refusal::OtherInvitation));
    assert_eq!(why(p.expect(None), &open), Some(Refusal::OtherInvitation));
    assert_eq!(why(Expect { me: None, ..good }, &open), Some(Refusal::OtherReader));
    assert_eq!(why(Expect { me: Some(p.author.authority()), ..good }, &open), Some(Refusal::OtherReader));
    assert_eq!(why(Expect { author: Author::Known(p.me.authority()), ..good }, &open), Some(Refusal::OtherAuthor));
    assert_eq!(why(Expect { window: 8, ..good }, &open), Some(Refusal::WindowTooLarge));
    let id = p.domain.id(p.author.authority());
    assert_eq!(why(Expect { author: Author::Id(&id), ..good }, &open), Some(Refusal::UnknownAuthority));
    for i in (0..open.len()).step_by(41) {
        let mut changed = open.clone();
        changed[i] ^= 1;
        assert!(why(good, &changed).is_some(), "byte {i}");
    }

    // the source introduces itself, or somebody else did
    let t = Terms { introduce: true, ..t };
    let shown = Source::open(&w, &p.author, &t, None).unwrap().1;
    let by_id = Expect { author: Author::Id(&id), ..p.expect(None) };
    assert_eq!(why(by_id, &shown), None);
    let hidden = Source::open(&w, &p.author, &terms(Order::Every, 9), None).unwrap().1;
    let mut registry = Registry::new();
    registry.apply(&p.domain, &Change::Known { authority: p.author.authority().to_vec() });
    assert!(Reader::open(&World { memory: &registry, ..w }, &by_id, &hidden).is_ok());

    // a reader that offered a key wants one
    let bare = Invitation::new(&w, Some(&p.me), 20, [1; 32], &[]).unwrap();
    let open = Source::open(&w, &p.author, &t, Some(p.accept(&bare))).unwrap().1;
    assert_eq!(why(p.expect(Some(&bare)), &open), None);
}

#[test]
fn a_source_answers_only_what_makes_sense() {
    let p = place();
    let w = p.world();
    let nonce = hapteron_awslc::random();
    let ask = |me: Option<&dyn Signer>, until, seal| {
        let offers = [(Id::Number(seal), Id::Number(X_WING))];
        let slow = World { now: 1, ..w }; // the clock of the reader
        let i = Invitation::new(&slow, me, until, nonce, &offers).unwrap();
        Asked::read(&p.domain, i.frame()).unwrap().accept(&w).err()
    };
    assert_eq!(ask(None, 20, HMAC_SHA_256_128), None, "tags for whoever asks");
    assert_eq!(ask(None, 20, AES_256_GCM), Some(Refusal::Anonymous), "but nobody encrypts for a stranger");
    assert_eq!(ask(Some(&p.me), 9, AES_256_GCM), Some(Refusal::NotNow));
    let invitation = p.invite(AES_256_GCM);
    let without = p.modules.clone().without_seal(Id::Number(AES_256_GCM));
    let asked = Asked::read(&p.domain, invitation.frame()).unwrap();
    assert_eq!(asked.accept(&World { modules: &without, ..w }).err(), Some(Refusal::UnknownModule));
    let mut changed = invitation.frame().to_vec();
    changed[60] ^= 1;
    assert!(Asked::read(&p.domain, &changed).and_then(|a| a.accept(&w).map(|_| ())).is_err());

    // what the terms do not allow
    let open = |t: &Terms<'_>, sealed: bool| {
        let answer = sealed.then(|| p.accept(&p.invite(AES_256_GCM)));
        Source::open(&w, &p.author, t, answer).err()
    };
    assert_eq!(open(&terms(Order::Every, 0), false), Some(Refusal::NotThisKind), "nothing would ever be proven");
    assert_eq!(open(&terms(Order::Any, 0), false), Some(Refusal::NotThisKind));
    assert_eq!(open(&terms(Order::Any, 9), true), Some(Refusal::NotThisKind));
}

/// A cheaper key signs the checkpoints. The author signs only the opening.
#[test]
fn another_key_signs_the_checkpoints() {
    let p = place();
    let worker = key(ED25519);
    let t = Terms { signer: Some(worker.authority()), ..terms(Order::Every, 9) };
    let (mut source, mut reader) = p.sealed(AES_256_GCM, &t);
    let f = data(&mut source, b"secret");
    read(&mut reader, &p.world(), &f).unwrap();
    let batch = source.cut(true).unwrap();
    let proof = worker.prove(&batch.statement()).unwrap();
    let wrong = p.author.prove(&batch.statement()).unwrap();
    assert_eq!(source.checkpoint(&p.world(), &batch, &wrong), Err(Refusal::BadSignature), "it named somebody else");
    let frame = source.checkpoint(&p.world(), &batch, &proof).unwrap();
    let mut by_author = frame[..frame.len() - proof.len()].to_vec();
    by_author.extend(wrong);
    let n = by_author.len() as u32;
    by_author[..4].copy_from_slice(&n.to_be_bytes());
    let c = claim(&mut reader, &p.world(), &by_author).unwrap();
    assert!(reader.settle(&p.world(), &[c]).is_err(), "it named somebody else");
    let c = claim(&mut reader, &p.world(), &frame).unwrap();
    let evidence = c.evidence(0).unwrap();
    reader.settle(&p.world(), &[c]).unwrap();
    let shown = p.world().check_evidence(p.author.authority(), b"secret", &evidence).unwrap();
    assert_eq!(shown.opening.signer, worker.authority());
    assert!(p.world().check_evidence(worker.authority(), b"secret", &evidence).is_err());
}

/// A guess about an encrypted message cannot be checked against its checkpoint.
#[test]
fn checkpoints_do_not_betray_encrypted_messages() {
    let p = place();
    for (seal, betrays) in [(AES_256_GCM, false), (HMAC_SHA_256_128, true)] {
        let (mut source, _) = p.sealed(seal, &terms(Order::Every, 9));
        data(&mut source, b"yes");
        let frame = p.checkpoint(&mut source, false);
        let mut guess = [0; 32];
        let leaf = [&[0][..], &[0; 8], &[0], b"yes"];
        hapteron_awslc::Sha::S256.run(&leaf, &mut guess);
        assert_eq!(frame.windows(32).any(|w| w == guess), betrays);
    }
}

/// Nobody signs a batch. Its messages go into the next one, at the same positions.
#[test]
fn an_unsigned_batch_is_put_back() {
    let p = place();
    for (order, seal) in [(Order::Every, None), (Order::Every, Some(AES_256_GCM)), (Order::Any, None)] {
        let t = terms(order, 6);
        let (mut source, mut reader) = seal.map_or_else(|| p.public(&t), |s| p.sealed(s, &t));
        let w = p.world();
        let mut frames = Vec::new();
        let mut say = |source: &mut Source, n: u8| {
            if order == Order::Any {
                source.add(&[n]).unwrap();
            } else {
                frames.push(data(source, &[n]));
            }
        };
        (0..3).for_each(|n| say(&mut source, n));
        let first = source.cut(false).unwrap();
        let nothing = source.cut(true).unwrap();
        assert_eq!(source.put_back(&first), Err(Refusal::OutOfOrder), "not the newest");
        assert_eq!(source.put_back(&nothing), Ok(()));
        assert_eq!(source.put_back(&nothing), Err(Refusal::OutOfOrder), "not twice");
        (3..5).for_each(|n| say(&mut source, n));
        assert_eq!(source.put_back(&first), Ok(()));
        assert_eq!((source.waiting(), source.room()), (5, Some(1)));
        let batch = source.cut(false).unwrap();
        assert_eq!((batch.first(), batch.count()), (0, 5));
        let proof = p.author.prove(&batch.statement()).unwrap();
        let mut checkpoint = source.checkpoint(&w, &batch, &proof).unwrap();
        if order == Order::Every {
            for f in &mut frames {
                reader.take(&w, f).unwrap();
            }
            assert_eq!(source.put_back(&batch), Err(Refusal::OutOfOrder), "it was sent");
        }
        let Ok(Event::Checkpoint(c)) = reader.take(&w, &mut checkpoint) else { panic!() };
        reader.settle(&w, &[c]).unwrap();
        for n in 0..5 {
            let evidence = batch.evidence(n, &proof).unwrap();
            assert_eq!(w.check_evidence(p.author.authority(), &[n as u8], &evidence).unwrap().position, n);
            if order == Order::Any {
                let mut f = vec![0; 200];
                let length = batch.data(n, &[n as u8], &mut f).unwrap();
                assert!(
                    matches!(reader.take(&w, &mut f[..length]), Ok(Event::Message { position, .. }) if position == n)
                );
            }
        }
    }
    // Messages that came in the meantime may fill the window.
    let (mut source, _) = p.public(&terms(Order::Any, 6));
    (0..4).for_each(|n| assert!(source.add(&[n]).is_ok()));
    let batch = source.cut(false).unwrap();
    (0..3).for_each(|n| assert!(source.add(&[n]).is_ok()));
    assert_eq!(source.put_back(&batch), Err(Refusal::CheckpointDue));
    let (mut other, _) = p.public(&Terms { nonce: [9; 32], ..terms(Order::Any, 6) });
    assert_eq!(other.put_back(&batch), Err(Refusal::OtherStream));
}
