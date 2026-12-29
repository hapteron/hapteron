//! Whatever arrives, there is an answer: nothing panics, and nothing that was changed is accepted.

use hapteron::{numbers::*, *};
use hapteron_system_tests::{Dice, domain, key, terms};

fn damage(dice: &mut Dice, b: &[u8]) -> Vec<u8> {
    let mut b = b.to_vec();
    for _ in 0..=dice.below(3) {
        let i = dice.below(b.len().max(1));
        match dice.below(6) {
            0 => b.truncate(i),
            1 => {
                let more = dice.bytes(9);
                b.splice(i..i, more);
            }
            2 => drop(b.drain(i..(i + 1 + dice.below(5)).min(b.len()))),
            3 if !b.is_empty() => b[i] = [0, 1, 2, 3, 4, 127, 128, 255][dice.below(8)],
            4 if b.len() > i + 4 => b[i..i + 4].copy_from_slice(&[255; 4]),
            _ if !b.is_empty() => b[i] ^= 1 << dice.below(8),
            _ => {}
        }
    }
    b
}

/// Let the length in the head be right, so that the damage is found further inside.
fn fix_length(f: &mut [u8]) {
    let n = f.len() as u32;
    if let Some(head) = f.get_mut(..4) {
        head.copy_from_slice(&n.to_be_bytes());
    }
}

#[test]
fn damaged_input_is_refused() {
    let rounds: usize = std::env::var("ROUNDS").ok().and_then(|r| r.parse().ok()).unwrap_or(20_000);
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let w = World { modules: &modules, domain: &d, now: 5, memory: &Nothing };
    let (author, me, worker) = (key(ED25519), key(ED25519), key(P256));
    let mut dice = Dice::new(20_261_227);
    for (round, seal) in [None, Some(HMAC_SHA_256_128), Some(AES_256_GCM)].iter().cycle().take(rounds / 500).enumerate()
    {
        let order = if round % 2 == 0 { Order::Every } else { Order::Any };
        let window = if seal.is_some() && order == Order::Any { 0 } else { 40 };
        let offers = seal.map(|s| (Id::Number(s), Id::Number(X_WING)));
        let i = Invitation::new(&w, Some(&me), 9, [0; 32], offers.as_slice()).unwrap();
        for _ in 0..50 {
            let mut f = damage(&mut dice, i.frame());
            fix_length(&mut f);
            let fine = f == i.frame();
            assert_eq!(Asked::read(&d, &f).and_then(|a| a.accept(&w)).is_ok(), fine);
        }
        let answer = Asked::read(&d, i.frame()).unwrap().accept(&w).unwrap();
        let helper = key(ED25519);
        let grant = Grant::new(&w, &author, helper.authority(), 0, 9).unwrap();
        let what = grant.frame().unwrap();
        let ends =
            [Revocation::new(&d, &author, &what), Revocation::all(&w, &author)].map(|r| r.unwrap().frame().unwrap());
        for f in ends.iter().chain([&what]) {
            let ask = |f: &[u8]| match Header::read(f)?.ok_or(Refusal::Malformed)?.kind {
                Type::Grant => w.check_grant(&Grant::read(f)?),
                _ => w.revoke(&Revocation::read(f)?).map(drop),
            };
            assert_eq!(ask(f), Ok(()));
            for _ in 0..50 {
                let mut changed = damage(&mut dice, f);
                fix_length(&mut changed);
                assert_eq!(ask(&changed).is_ok(), changed == *f);
                let _ = Revocation::unsigned(&d, author.authority(), &changed);
            }
        }
        let grant = Delegate::new(&grant, Box::new(helper)).unwrap();
        let t = Terms { signer: Some(worker.authority()), introduce: true, ..terms(order, window) };
        let (mut source, open) = Source::open(&w, &grant, &t, Some(answer)).unwrap();
        let expect = Expect {
            author: Author::Known(author.authority()),
            me: Some(me.authority()),
            invitation: Some(&i),
            window: 40,
        };
        for _ in 0..50 {
            let mut f = damage(&mut dice, &open);
            fix_length(&mut f);
            assert_eq!(Reader::open(&w, &expect, &f).is_ok(), f == open);
        }
        let mut reader = Reader::open(&w, &expect, &open).unwrap();
        let messages: Vec<Vec<u8>> = (0..20).map(|_| dice.bytes(40)).collect();
        let mut frames: Vec<Vec<u8>> = Vec::new();
        let mut evidence = Vec::new();
        if seal.is_none() && order == Order::Any {
            messages.iter().for_each(|m| assert!(source.add(m).is_ok()));
        } else {
            for m in &messages {
                let mut f = vec![0; m.len() + source.overhead()];
                source.data(m, &mut f).unwrap();
                frames.push(f);
            }
        }
        if window > 0 {
            let batch = source.cut(false).unwrap();
            let proof = worker.prove(&batch.statement()).unwrap();
            frames.push(source.checkpoint(&w, &batch, &proof).unwrap());
            if frames.len() == 1 {
                for (p, m) in messages.iter().enumerate() {
                    let mut f = vec![0; m.len() + batch.overhead()];
                    let n = batch.data(p as u64, m, &mut f).unwrap();
                    f.truncate(n);
                    frames.push(f);
                }
            }
            evidence = (0..20).map(|p| batch.evidence(p, &proof).unwrap()).collect();
        }
        for f in &frames {
            for _ in 0..12 {
                let mut changed = damage(&mut dice, f);
                fix_length(&mut changed);
                if changed == *f {
                    continue;
                }
                match reader.take(&w, &mut changed) {
                    Ok(Event::Checkpoint(c)) => assert!(reader.settle(&w, &[c]).is_err()),
                    // without a key, a changed message is found by the next checkpoint, so do not go on with it
                    Ok(Event::Unproven { .. }) => {
                        reader = Reader::open(&w, &expect, &open).unwrap();
                        let position = u64::from_be_bytes(f[16..24].try_into().unwrap()) as usize;
                        frames[..position].iter().for_each(|f| assert!(reader.take(&w, &mut f.clone()).is_ok()));
                    }
                    other => assert!(other.is_err()),
                }
            }
            let mut f = f.clone();
            if let Event::Checkpoint(c) = reader.take(&w, &mut f).expect("the damage left no trace") {
                reader.settle(&w, &[c]).unwrap();
            }
        }
        for (e, m) in evidence.iter().zip(&messages) {
            assert!(w.check_evidence(author.authority(), m, e).is_ok());
            for _ in 0..5 {
                let mut changed = damage(&mut dice, e);
                fix_length(&mut changed);
                assert_eq!(w.check_evidence(author.authority(), m, &changed).is_ok(), changed == *e);
            }
        }
        for _ in 0..100 {
            let mut noise = dice.bytes(60);
            fix_length(&mut noise);
            assert!(reader.take(&w, &mut noise).is_err());
            assert!(w.verify(&dice.bytes(60), &dice.bytes(32), &dice.bytes(60)).is_err());
            assert!(w.check_evidence(author.authority(), b"", &noise).is_err());
        }
    }
}
