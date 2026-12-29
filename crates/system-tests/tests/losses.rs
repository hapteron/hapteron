//! Frames that get lost, arrive twice, come late, were damaged or were forged on their way.

use std::collections::{BTreeMap, BTreeSet};

use hapteron::{numbers::*, *};
use hapteron_system_tests::{Dice, domain, key, terms};

struct Place {
    modules: Modules,
    domain: Domain,
    author: Native,
    me: Native,
}

fn place() -> Place {
    let modules = hapteron_awslc::modules();
    Place { domain: domain(&modules), modules, author: key(ED25519), me: key(ED25519) }
}

impl Place {
    fn world(&self) -> World<'_> {
        World { modules: &self.modules, domain: &self.domain, now: 10, memory: &Nothing }
    }

    /// A stream, its first frame, and a reader. Without a seal it is for everybody.
    fn stream(&self, seal: Option<i32>, t: &Terms<'_>) -> (Source, Vec<u8>, Reader) {
        let w = self.world();
        let offers = seal.map(|s| (Id::Number(s), Id::Number(X_WING)));
        let i = Invitation::new(&w, Some(&self.me), 20, hapteron_awslc::random(), offers.as_slice()).unwrap();
        let answer = Asked::read(&self.domain, i.frame()).unwrap().accept(&w).unwrap();
        let (source, open) = Source::open(&w, &self.author, t, Some(answer)).unwrap();
        let me = Some(self.me.authority());
        let e = Expect { me, invitation: Some(&i), ..Expect::of(self.author.authority()) };
        let reader = Reader::open(&w, &e, &open).unwrap();
        (source, open, reader)
    }

    fn checkpoint(&self, source: &mut Source, last: bool) -> Vec<u8> {
        let batch = source.cut(last).unwrap();
        source.checkpoint(&self.world(), &batch, &self.author.prove(&batch.statement()).unwrap()).unwrap()
    }

    /// Give a frame to the reader. The result is the claim, if it was a checkpoint.
    fn take(&self, reader: &mut Reader, frame: &[u8]) -> Result<Option<Box<Claim>>, Refusal> {
        Ok(match reader.take(&self.world(), &mut frame.to_vec())? {
            Event::Checkpoint(claim) => Some(claim),
            _ => None,
        })
    }

    fn settle(&self, reader: &mut Reader, claims: &[Box<Claim>]) -> Result<(), Refusal> {
        reader.settle(&self.world(), claims)
    }
}

fn data(source: &mut Source, message: &[u8]) -> Vec<u8> {
    let mut frame = vec![0; message.len() + source.overhead()];
    source.data(message, &mut frame).unwrap();
    frame
}

fn damaged(frame: &[u8]) -> Vec<u8> {
    let mut frame = frame.to_vec();
    *frame.last_mut().unwrap() ^= 1;
    frame
}

fn stream(p: &Place, open: &[u8]) -> Digest {
    let n = u32::from_be_bytes([0, open[8], open[9], open[10]]) as usize;
    p.domain.statement(Kind::Open, &open[11..11 + n]).digest
}

/// What the signature of a checkpoint covers.
fn says(p: &Place, open: &[u8], c: &[u8]) -> Vec<u8> {
    [&stream(p, open)[..], &c[16..28], &[c[5]], &c[28..92]].concat()
}

/// A frame with these bytes, which say how many they are.
fn finished(mut f: Vec<u8>) -> Vec<u8> {
    let n = f.len() as u32;
    f[..4].copy_from_slice(&n.to_be_bytes());
    f
}

/// What anybody can write who sees the frames: a checkpoint that fits, but has no signature.
fn forged(p: &Place, open: &[u8], before: &[Vec<u8>], first: u64, count: u32, last: bool, root: &[u8]) -> Vec<u8> {
    let stream = stream(p, open);
    let head = before.last().map_or(stream, |c| p.domain.statement(Kind::Checkpoint, &says(p, open, c)).digest);
    let kind = [0, 0, 0, 0, 1, u8::from(last), 0, 4];
    finished([&kind[..], &stream[..8], &first.to_be_bytes(), &count.to_be_bytes(), &head, root].concat())
}

fn sha(b: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    hapteron_awslc::Sha::S256.run(&[b], &mut out);
    out
}

const NO_MESSAGES: &[u8] = &[0];

/// Only the source can end a stream.
#[test]
fn a_forged_end_changes_nothing() {
    let p = place();
    for (seal, window) in [(Some(AES_256_GCM), 0), (Some(HMAC_SHA_256_128), 0), (Some(AES_256_GCM), 9), (None, 9)] {
        let (mut source, open, mut reader) = p.stream(seal, &terms(Order::Every, window));
        for i in 0..3 {
            p.take(&mut reader, &data(&mut source, &[i])).unwrap();
        }
        let forged = forged(&p, &open, &[], if window == 0 { 0 } else { 3 }, 0, true, &sha(NO_MESSAGES));
        if window == 0 {
            assert_eq!(p.take(&mut reader, &forged).err(), Some(Refusal::NotThisKind));
            assert!(!reader.ended());
            p.take(&mut reader, &data(&mut source, b"next")).unwrap();
            let mut end = vec![0; source.overhead()];
            source.end(&mut end).unwrap();
            p.take(&mut reader, &end).unwrap();
        } else {
            // it names the opening as the checkpoint before it, but there would be one more with three messages
            assert_eq!(p.take(&mut reader, &forged).err(), Some(Refusal::OtherHistory));
            let first = p.checkpoint(&mut source, false);
            let c = p.take(&mut reader, &first).unwrap().unwrap();
            let forged = self::forged(&p, &open, &[first], 3, 0, true, &sha(NO_MESSAGES));
            let f = p.take(&mut reader, &forged).unwrap().unwrap();
            assert!(!reader.ended(), "nobody has looked at the signature yet");
            p.take(&mut reader, &data(&mut source, b"next")).unwrap();
            assert!(p.settle(&mut reader, &[c, f]).is_err());
            assert!(!reader.ended() && reader.proven() == 3);
            let last = p.take(&mut reader, &p.checkpoint(&mut source, true)).unwrap().unwrap();
            assert_eq!((p.settle(&mut reader, &[last]), reader.proven()), (Ok(()), 4));
        }
        assert!(reader.ended());
    }
}

/// One checkpoint is lost or damaged. The next one proves the messages of both.
#[test]
fn a_lost_checkpoint_does_no_harm() {
    let p = place();
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Fate {
        Lost,
        /// Its signature is damaged, and this is found out before, after, or together with the next one.
        Before,
        After,
        Together,
    }
    for seal in [None, Some(HMAC_SHA_256_128), Some(AES_256_GCM)] {
        for fate in [Fate::Lost, Fate::Before, Fate::After, Fate::Together] {
            for last in [false, true] {
                let (mut source, _, mut reader) = p.stream(seal, &terms(Order::Every, 4));
                let send = |source: &mut Source, reader: &mut Reader, n: u8| {
                    (0..n).for_each(|i| drop(p.take(reader, &data(source, &[i])).unwrap()));
                };
                send(&mut source, &mut reader, 2);
                let c = p.take(&mut reader, &p.checkpoint(&mut source, false)).unwrap().unwrap();
                p.settle(&mut reader, &[c]).unwrap();
                send(&mut source, &mut reader, 4);
                let wrong = damaged(&p.checkpoint(&mut source, false));
                let wrong = if fate == Fate::Lost { None } else { p.take(&mut reader, &wrong).unwrap() };
                let mut wrong = Vec::from_iter(wrong);
                if fate == Fate::Before {
                    assert_eq!(p.settle(&mut reader, &wrong), Err(Refusal::BadSignature));
                    wrong.clear();
                }
                send(&mut source, &mut reader, 4);
                let next = p.take(&mut reader, &p.checkpoint(&mut source, last)).unwrap().unwrap();
                let evidence = next.evidence(7).unwrap();
                if fate == Fate::Together {
                    wrong.push(next);
                    p.settle(&mut reader, &wrong).unwrap();
                } else {
                    if fate == Fate::After {
                        assert_eq!(p.settle(&mut reader, &wrong), Err(Refusal::BadSignature));
                    }
                    assert_eq!(reader.proven(), 2, "{seal:?} {fate:?}");
                    p.settle(&mut reader, &[next]).unwrap();
                }
                assert_eq!((reader.proven(), reader.ended()), (10, last), "{seal:?} {fate:?}");
                assert_eq!(p.world().check_evidence(p.author.authority(), &[1], &evidence).unwrap().position, 7);
                if !last {
                    send(&mut source, &mut reader, 1);
                    let c = p.take(&mut reader, &p.checkpoint(&mut source, true)).unwrap().unwrap();
                    p.settle(&mut reader, &[c]).unwrap();
                    assert!(reader.ended() && reader.proven() == 11);
                }
            }
        }
    }
}

/// If two in a row are missing, the reader cannot tell what they were. It says so, and its memory does not grow.
#[test]
fn two_lost_checkpoints() {
    let p = place();
    let (mut source, _, mut reader) = p.stream(None, &terms(Order::Every, 5));
    for _ in 0..2 {
        for i in 0..5 {
            p.take(&mut reader, &data(&mut source, &[i])).unwrap();
        }
        p.checkpoint(&mut source, false);
    }
    assert_eq!(p.take(&mut reader, &data(&mut source, b"m")).err(), Some(Refusal::CheckpointDue));
    let (mut source, _, mut reader) = p.stream(None, &terms(Order::Every, 5));
    for n in 0..3 {
        p.take(&mut reader, &data(&mut source, b"m")).unwrap();
        let c = p.checkpoint(&mut source, false);
        if n == 2 {
            assert_eq!(p.take(&mut reader, &c).err(), Some(Refusal::OtherHistory));
        }
    }
}

/// A source notices that a proof is not from its author, before any reader does.
#[test]
fn a_wrong_proof_is_not_sent() {
    let p = place();
    let (mut source, _, mut reader) = p.stream(None, &terms(Order::Every, 5));
    p.take(&mut reader, &data(&mut source, b"m")).unwrap();
    let batch = source.cut(false).unwrap();
    let wrong = p.me.prove(&batch.statement()).unwrap();
    assert_eq!(source.checkpoint(&p.world(), &batch, &wrong), Err(Refusal::BadSignature));
    assert_eq!(source.room(), Some(4), "it was not sent");
    source.put_back(&batch).unwrap();
    p.take(&mut reader, &data(&mut source, b"n")).unwrap();
    let c = p.take(&mut reader, &p.checkpoint(&mut source, false)).unwrap().unwrap();
    assert_eq!((p.settle(&mut reader, &[c]), reader.proven()), (Ok(()), 2));
}

/// The reader remembers a hash for each message that waits. A checkpoint that nobody signed does not make this more.
#[test]
fn a_wrong_checkpoint_makes_no_room() {
    let p = place();
    let (mut source, _, mut reader) = p.stream(None, &terms(Order::Every, 4));
    for _ in 0..2 {
        for i in 0..4 {
            p.take(&mut reader, &data(&mut source, &[i])).unwrap();
        }
        let claim = p.take(&mut reader, &damaged(&p.checkpoint(&mut source, false))).unwrap().unwrap();
        assert_eq!(p.settle(&mut reader, &[claim]), Err(Refusal::BadSignature));
    }
    assert_eq!(p.take(&mut reader, &data(&mut source, b"m")).err(), Some(Refusal::CheckpointDue));
}

/// Checkpoints that arrive twice are nothing to worry about.
#[test]
fn second_copies() {
    let p = place();
    for order in [Order::Every, Order::Any] {
        let (mut source, _, mut reader) = p.stream(None, &terms(order, 5));
        let mut frames = Vec::new();
        for _ in 0..2 {
            if order == Order::Every {
                p.take(&mut reader, &data(&mut source, b"m")).unwrap();
            } else {
                source.add(b"m").unwrap();
            }
            frames.push(p.checkpoint(&mut source, false));
        }
        for f in &frames {
            let both = [f, f].map(|f| p.take(&mut reader, f).unwrap().unwrap());
            assert_eq!(p.settle(&mut reader, &both), Ok(()), "both came before one of them was checked");
            assert_eq!(p.take(&mut reader, f).err(), Some(Refusal::Repeated));
        }
        assert_eq!(p.take(&mut reader, &frames[0]).err(), Some(Refusal::Repeated));

        // of two copies, the first one was damaged
        if order == Order::Every {
            p.take(&mut reader, &data(&mut source, b"m")).unwrap();
        } else {
            source.add(b"m").unwrap();
        }
        let f = p.checkpoint(&mut source, false);
        let (bad, good) = (p.take(&mut reader, &damaged(&f)).unwrap(), p.take(&mut reader, &f).unwrap());
        assert_eq!(p.settle(&mut reader, &[bad.unwrap()]), Err(Refusal::BadSignature));
        assert_eq!(p.settle(&mut reader, &[good.unwrap()]), Ok(()));
        assert_eq!(reader.proven(), if order == Order::Every { 3 } else { 0 });
    }
}

/// Everything that can happen to checkpoints on their way, at random. Nothing is proven that the source did not sign,
/// and as long as no two in a row are missing, everything is.
#[test]
fn checkpoints_at_random() {
    let p = place();
    let mut dice = Dice::new(20_261_229);
    let rounds: usize = std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(300);
    for round in 0..rounds {
        let seal = [None, Some(HMAC_SHA_256_128), Some(AES_256_GCM)][round % 3];
        let (mut source, open, mut reader) = p.stream(seal, &terms(Order::Every, 8));
        let (mut sent, mut waiting) = (Vec::<Vec<u8>>::new(), Vec::new());
        let (mut lost, mut arrived, mut leaves) = (false, 0, Vec::new());
        for step in 0..30u8 {
            for _ in 0..=dice.below(4) {
                let position = source.sent();
                p.take(&mut reader, &data(&mut source, &[step])).unwrap();
                leaves.push(sha(&[&[0][..], &position.to_be_bytes(), &[0, step]].concat()));
            }
            // somebody else sends one that fits as well as it can be made to
            if dice.below(3) == 0 && !lost {
                let first = sent.last().map_or(0, |c| end(c));
                let forged = if dice.below(2) == 0 {
                    forged(&p, &open, &sent, first, 0, dice.below(2) == 0, &sha(NO_MESSAGES))
                } else {
                    forged(&p, &open, &sent, first, 1, false, &leaves[first as usize])
                };
                if let Ok(Some(c)) = p.take(&mut reader, &forged) {
                    waiting.push(c);
                }
            }
            let frame = p.checkpoint(&mut source, false);
            let fate = dice.below(6);
            if fate == 0 && !lost {
                lost = true;
            } else if fate == 1 && !lost {
                lost = true;
                waiting.extend(p.take(&mut reader, &damaged(&frame)).unwrap());
            } else {
                for _ in 0..=usize::from(fate == 2) {
                    waiting.extend(p.take(&mut reader, &frame).expect("only one before it is missing"));
                }
                (lost, arrived) = (false, source.sent());
            }
            sent.push(frame);
            while !waiting.is_empty() && dice.below(2) == 0 {
                let some: Vec<_> = waiting.drain(..=dice.below(waiting.len())).collect();
                let _ = p.settle(&mut reader, &some);
            }
            assert!(reader.proven() <= arrived && !reader.ended());
        }
        let _ = p.settle(&mut reader, &waiting);
        assert_eq!(reader.proven(), arrived, "round {round}");
        let last = p.take(&mut reader, &p.checkpoint(&mut source, true)).unwrap().unwrap();
        assert_eq!(p.settle(&mut reader, &[last]), Ok(()));
        assert!(reader.ended() && reader.proven() == source.sent());
    }
}

/// Where the messages of a checkpoint end.
fn end(checkpoint: &[u8]) -> u64 {
    Header::position(checkpoint).unwrap() + u64::from(u32::from_be_bytes(checkpoint[24..28].try_into().unwrap()))
}

/// Messages without a key in any order: whatever arrives, and however often, each is read at most once.
#[test]
fn nothing_is_read_twice() {
    let p = place();
    let mut dice = Dice::new(4711);
    let mut total = 0;
    for _ in 0..20 {
        let (mut source, _, mut reader) = p.stream(None, &terms(Order::Any, 10));
        let mut frames = Vec::new();
        for n in 0..40 {
            let count = 1 + dice.below(6);
            for i in 0..count {
                source.add(&[n, i as u8]).unwrap();
            }
            let batch = source.cut(false).unwrap();
            let proof = p.author.prove(&batch.statement()).unwrap();
            frames.push((batch.first(), count, source.checkpoint(&p.world(), &batch, &proof).unwrap()));
            for i in 0..count {
                let mut f = vec![0; 2 + batch.overhead()];
                let length = batch.data(batch.first() + i as u64, &[n, i as u8], &mut f).unwrap();
                f.truncate(length);
                frames.push((batch.first() + i as u64, 0, f));
            }
        }
        frames.push((0, 0, p.checkpoint(&mut source, true)));

        // the rule once more, in the simplest way: the eight checkpoints with the highest positions
        let mut kept = BTreeMap::<u64, usize>::new();
        let mut read = BTreeSet::new();
        let mut at = 0usize;
        for step in 0..3000 {
            // mostly forward, sometimes back, and once everything again from the beginning
            at = if step == 2000 { 0 } else { (at + dice.below(6)).saturating_sub(dice.below(5)) };
            if dice.below(40) == 0 {
                at = dice.below(frames.len());
            }
            let (position, count, frame) = &frames[at.min(frames.len() - 1)];
            let got = p.take(&mut reader, frame).and_then(|c| c.map_or(Ok(()), |c| p.settle(&mut reader, &[c])));
            let kind = Header::read(frame).unwrap().unwrap();
            let too_late = kept.len() == 8 && position < kept.keys().next().unwrap();
            let expected = if kind.last() {
                Ok(())
            } else if kind.kind == Type::Checkpoint {
                if kept.get(position) == Some(count) {
                    Err(Refusal::Repeated)
                } else if too_late {
                    Err(Refusal::TooLate)
                } else {
                    kept.insert(*position, *count);
                    if kept.len() > 8 {
                        kept.pop_first();
                    }
                    Ok(())
                }
            } else {
                let covers = |(first, count): (&u64, &usize)| (*first..*first + *count as u64).contains(position);
                match kept.iter().any(covers) {
                    true if read.insert(*position) => Ok(()),
                    true => Err(Refusal::Repeated),
                    false if too_late => Err(Refusal::TooLate),
                    false => Err(Refusal::NoCheckpoint),
                }
            };
            assert_eq!(got, expected, "step {step}, position {position}");
        }
        total += read.len();
    }
    assert!(total > 1000, "{total} messages do not show much");
}

/// An author can sign checkpoints that no source would make, because they do not go together. A reader does not follow.
#[test]
fn an_author_contradicts_itself() {
    let p = place();
    // each message is one byte, the same as its position
    let leaf = |i: u8| sha(&[&[0][..], &u64::from(i).to_be_bytes(), &[0, i]].concat());
    let root = |of: std::ops::Range<u8>| of.map(leaf).reduce(|a, b| sha(&[&[1][..], &a, &b].concat())).unwrap();
    let signed = |open: &[u8], before: &[Vec<u8>], of: std::ops::Range<u8>, last| {
        let mut f = forged(&p, open, before, of.start.into(), of.len() as u32, last, &root(of.clone()));
        f.extend(p.author.prove(&p.domain.statement(Kind::Checkpoint, &says(&p, open, &f))).unwrap());
        finished(f)
    };

    // more messages than the window, even if the reader has them all
    let (mut source, open, mut reader) = p.stream(None, &terms(Order::Every, 2));
    for i in 0..3 {
        if i == 2 {
            p.checkpoint(&mut source, false); // it gets lost
        }
        p.take(&mut reader, &data(&mut source, &[i])).unwrap();
    }
    assert_eq!(p.take(&mut reader, &signed(&open, &[], 0..3, false)).err(), Some(Refusal::Malformed));
    assert!(p.take(&mut reader, &signed(&open, &[], 0..2, false)).is_ok());

    // the last one leaves a message out, and something follows the last one
    let (mut source, open, mut reader) = p.stream(None, &terms(Order::Every, 4));
    for i in 0..2 {
        p.take(&mut reader, &data(&mut source, &[i])).unwrap();
    }
    assert_eq!(p.take(&mut reader, &signed(&open, &[], 0..1, true)).err(), Some(Refusal::OtherHistory));
    let last = signed(&open, &[], 0..2, true);
    let claim = p.take(&mut reader, &last).unwrap().unwrap();
    p.take(&mut reader, &data(&mut source, &[2])).expect("nobody has checked yet that it was the last one");
    assert_eq!(p.take(&mut reader, &signed(&open, &[last], 2..3, false)).err(), Some(Refusal::OtherHistory));
    p.settle(&mut reader, &[claim]).unwrap();
    assert!(reader.ended() && reader.proven() == 2);

    // two lines of checkpoints: once one of them is confirmed, nothing follows the other one
    let (mut source, open, mut reader) = p.stream(None, &terms(Order::Every, 4));
    for i in 0..2 {
        p.take(&mut reader, &data(&mut source, &[i])).unwrap();
    }
    let (both, one) = (signed(&open, &[], 0..2, false), signed(&open, &[], 0..1, false));
    let two = signed(&open, std::slice::from_ref(&one), 1..2, false);
    let [claim, ..] = [&both, &one, &two].map(|f| p.take(&mut reader, f).unwrap().unwrap());
    p.settle(&mut reader, &[claim]).unwrap();
    p.take(&mut reader, &data(&mut source, &[2])).unwrap();
    assert_eq!(p.take(&mut reader, &signed(&open, &[two], 2..3, false)).err(), Some(Refusal::OtherHistory));
    assert!(p.take(&mut reader, &signed(&open, &[both], 2..3, false)).is_ok());

    // in any order: one position belongs to two checkpoints
    let (_, open, mut reader) = p.stream(None, &terms(Order::Any, 2));
    assert_eq!(p.take(&mut reader, &signed(&open, &[], 0..3, false)).err(), Some(Refusal::Malformed));
    let (one, two) = (signed(&open, &[], 0..2, false), signed(&open, &[], 1..3, false));
    let claims = [&one, &two].map(|f| p.take(&mut reader, f).unwrap().unwrap());
    assert_eq!(p.settle(&mut reader, &claims), Err(Refusal::OtherHistory));
    assert_eq!(p.take(&mut reader, &two).err(), Some(Refusal::OtherHistory));
    let message = |i: u8, sibling: u8| {
        let head = [0, 0, 0, 0, 1, 2, 0, 3];
        finished([&head[..], &stream(&p, &open)[..8], &u64::from(i).to_be_bytes(), &[1], &leaf(sibling), &[i]].concat())
    };
    assert!(p.take(&mut reader, &message(1, 0)).is_ok());
    assert_eq!(p.take(&mut reader, &message(1, 2)).err(), Some(Refusal::Repeated), "not a second time");
}

/// The last checkpoint of a stream in any order says that nothing follows, once it is confirmed.
#[test]
fn the_end_in_any_order() {
    let p = place();
    let (mut source, _, mut reader) = p.stream(None, &terms(Order::Any, 10));
    source.add(b"m").unwrap();
    let batch = source.cut(true).unwrap();
    let frame = source.checkpoint(&p.world(), &batch, &p.author.prove(&batch.statement()).unwrap()).unwrap();
    let wrong = p.take(&mut reader, &damaged(&frame)).unwrap().unwrap();
    assert_eq!(p.settle(&mut reader, &[wrong]), Err(Refusal::BadSignature));
    assert!(!reader.ended());
    let right = p.take(&mut reader, &frame).unwrap().unwrap();
    p.settle(&mut reader, &[right]).unwrap();
    assert!(reader.ended());
    let mut f = vec![0; 1 + batch.overhead()];
    let n = batch.data(0, b"m", &mut f).unwrap();
    assert!(p.take(&mut reader, &f[..n]).is_ok(), "it was still on its way");
}
