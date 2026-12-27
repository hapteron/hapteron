//! What everything costs on this machine.

use std::{
    hint::black_box,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use hapteron::{numbers::*, *};
use hapteron_engine::{Batcher, Cached, Counters, Place, Publisher, Watched};

use crate::{SIGNATURES, domain, modules, signer};

const MESSAGE: usize = 100;

fn key(id: i32) -> Native {
    signer(id, &hapteron_rustcrypto::generate(id).expect("a key")).expect("a signer")
}

/// The time for one round in nanoseconds: the median of several samples of at least 10 milliseconds each.
fn time(mut f: impl FnMut()) -> f64 {
    let start = Instant::now();
    f();
    let once = start.elapsed().as_nanos().max(1);
    let n = (10_000_000 / once).clamp(1, 1_000_000) as u32;
    let mut samples: Vec<f64> = (0..15)
        .map(|_| {
            let start = Instant::now();
            (0..n).for_each(|_| f());
            start.elapsed().as_nanos() as f64 / f64::from(n)
        })
        .collect();
    samples.sort_by(f64::total_cmp);
    samples[7]
}

fn micro(ns: f64) -> String {
    if ns < 10_000.0 { format!("{:.2}", ns / 1000.0) } else { format!("{:.0}", ns / 1000.0) }
}

/// The signatures themselves.
pub fn signatures() {
    let (m, d) = (modules(), domain("bench"));
    let s = d.statement(Kind::Message, b"x");
    println!("One signature, in microseconds and bytes:\n");
    println!("{:<20}{:>10}{:>10}{:>12}{:>12}", "", "sign", "check", "signature", "public key");
    for (name, id) in SIGNATURES {
        let k = key(id);
        let proof = k.prove(&s).expect("a signature");
        let sign = time(|| drop(black_box(k.prove(&s))));
        let module = m.key(Id::Number(id)).expect("known");
        let public = &k.authority()[5..];
        let check = time(|| assert!(module.check(public, &s.digest, &proof[1..])));
        println!("{name:<20}{:>10}{:>10}{:>12}{:>12}", micro(sign), micro(check), proof.len() - 1, public.len());
    }
}

struct Pair {
    source: Source,
    reader: Reader,
}

fn pair(m: &Modules, d: &Domain, author: &Native, seal: Option<i32>, order: Order, window: u32) -> Pair {
    let me = key(ED25519);
    let w = World { modules: m, domain: d, now: 0, memory: &Nothing };
    let offers = seal.map(|s| (Id::Number(s), Id::Number(X_WING)));
    let i = Invitation::new(d, m, Some(&me), 9, hapteron_awslc::random(), offers.as_slice()).expect("an invitation");
    let answer = Asked::read(d, i.frame()).and_then(|a| a.accept(&w)).expect("an answer");
    let t = Terms { order, window, ..Terms::until(9, hapteron_awslc::random()) };
    let (source, open) = Source::open(d, author, &t, Some(answer)).expect("a stream");
    let e = Expect { me: Some(me.authority()), invitation: Some(&i), window, ..Expect::of(author.authority()) };
    Pair { reader: Reader::open(&w, &e, &open).expect("a reader"), source }
}

/// One message, compared with a signature for each message.
pub fn messages() {
    let (m, d) = (modules(), domain("bench"));
    let w = World { modules: &m, domain: &d, now: 0, memory: &Nothing };
    println!(
        "One message of {MESSAGE} bytes, in microseconds and bytes. With checkpoints, there is one for 1,000 messages,"
    );
    println!("signed with ML-DSA-65, and its cost is included.\n");
    println!("{:<50}{:>8}{:>8}{:>14}", "", "send", "read", "extra bytes");
    let message = [7; MESSAGE];
    for (name, id) in [("P-256 signature for each", P256), ("ML-DSA-65 signature for each", ML_DSA_65)] {
        let k = key(id);
        let send = time(|| drop(black_box(k.prove(&d.statement(Kind::Message, &message)))));
        let proof = k.prove(&d.statement(Kind::Message, &message)).expect("a signature");
        let read =
            time(|| assert!(w.verify(k.authority(), &d.statement(Kind::Message, &message).digest, &proof).is_ok()));
        println!("{name:<50}{:>8}{:>8}{:>14}", micro(send), micro(read), proof.len() - 1);
    }
    let author = key(ML_DSA_65);
    let kinds = [
        ("shared key, HMAC-SHA-256", Some(HMAC_SHA_256_128), Order::Any, 0),
        ("shared key, AES-256-GMAC", Some(AES_256_GMAC), Order::Any, 0),
        ("shared key, encrypted with AES-256-GCM", Some(AES_256_GCM), Order::Any, 0),
        ("shared key, HMAC-SHA-256, checkpoints", Some(HMAC_SHA_256_128), Order::Every, 1000),
        ("shared key, AES-256-GCM, checkpoints", Some(AES_256_GCM), Order::Every, 1000),
        ("for everybody, in order", None, Order::Every, 1000),
        ("for everybody, any order", None, Order::Any, 1000),
    ];
    for (name, seal, order, window) in kinds {
        let mut p = pair(&m, &d, &author, seal, order, window);
        const N: usize = 1000;
        let rounds = 60;
        let (mut send, mut read, mut bytes) = (Vec::new(), Vec::new(), 0);
        let mut frames = vec![vec![0; MESSAGE + 1000]; N];
        let mut lengths = vec![0; N];
        for _ in 0..rounds {
            let start = Instant::now();
            let holds = seal.is_none() && order == Order::Any;
            if holds {
                (0..N).for_each(|_| assert!(p.source.add(&message).is_ok()));
            } else {
                for (f, n) in frames.iter_mut().zip(&mut lengths) {
                    *n = p.source.data(&message, f).expect("room");
                }
            }
            let mut checkpoint = None;
            if window > 0 {
                let batch = p.source.cut(false).expect("a batch");
                let proof = author.prove(&batch.statement()).expect("a signature");
                checkpoint = Some(p.source.checkpoint(&batch, &proof).expect("a frame"));
                if holds {
                    for (i, (f, n)) in frames.iter_mut().zip(&mut lengths).enumerate() {
                        *n = batch.data(batch.first() + i as u64, &message, f).expect("room");
                    }
                }
            }
            send.push(start.elapsed().as_nanos() as f64 / N as f64);
            bytes = lengths.iter().sum::<usize>() - N * MESSAGE + checkpoint.as_ref().map_or(0, Vec::len);
            let start = Instant::now();
            let settle = |p: &mut Pair, c: &mut Option<Vec<u8>>| {
                if let Some(mut c) = c.take() {
                    let Ok(Event::Checkpoint(c)) = p.reader.take(&w, &mut c) else { panic!("a checkpoint") };
                    p.reader.settle(&w, &[c]).expect("a valid one");
                }
            };
            if holds {
                settle(&mut p, &mut checkpoint);
            }
            for (f, n) in frames.iter_mut().zip(&lengths) {
                assert!(p.reader.take(&w, &mut f[..*n]).is_ok());
            }
            settle(&mut p, &mut checkpoint);
            read.push(start.elapsed().as_nanos() as f64 / N as f64);
        }
        send.sort_by(f64::total_cmp);
        read.sort_by(f64::total_cmp);
        let (send, read) = (send[rounds / 2], read[rounds / 2]);
        println!("{name:<50}{:>8}{:>8}{:>14.1}", micro(send), micro(read), bytes as f64 / N as f64);
    }
}

/// What one signature after another covers when messages keep coming.
pub fn load() {
    println!(
        "A stream for everybody whose checkpoints are signed with ML-DSA-65 in one other thread, for one second each."
    );
    println!("The delay is the time from sending a message to having the checkpoint that proves it.\n");
    println!(
        "{:>14}{:>14}{:>16}{:>16}{:>14}{:>14}",
        "messages/s", "signatures/s", "messages each", "extra bytes", "delay p50", "delay p99"
    );
    let d = domain("bench");
    for rate in [100u64, 1_000, 10_000, 100_000, 1_000_000, 5_000_000] {
        let counters = Counters::new();
        let inner = Watched::new(key(ML_DSA_65), &counters, "signatures");
        let signer = Arc::new(Batcher::new(d.clone(), inner, 1000));
        let t = Terms { window: 1 << 20, ..Terms::until(9, hapteron_awslc::random()) };
        let (mut p, _) = Publisher::open(&d, &*signer, signer.clone(), &t, None).expect("a stream");
        let mut sent = Vec::with_capacity(rate as usize);
        let (mut delays, mut covered, mut bytes) = (Vec::with_capacity(rate as usize), 0usize, 0usize);
        let start = Instant::now();
        let mut on_frame = |f: &[u8], sent: &[Instant]| {
            bytes += f.len();
            if matches!(Header::read(f), Ok(Some(Header { kind: Type::Checkpoint, .. }))) {
                let count = u32::from_be_bytes(f[24..28].try_into().expect("4 bytes")) as usize;
                let now = Instant::now();
                delays.extend(sent[covered..covered + count].iter().map(|s| now.duration_since(*s)));
                covered += count;
            }
        };
        while start.elapsed() < Duration::from_secs(1) {
            let due = (start.elapsed().as_nanos() * u128::from(rate) / 1_000_000_000) as usize;
            // at most 32 at a time, so that the clock is read often enough
            for _ in sent.len()..due.min(sent.len() + 32) {
                sent.push(Instant::now());
                p.send(&[7; MESSAGE], &mut |f| on_frame(f, &sent)).expect("room");
            }
            p.poll(&mut |f| on_frame(f, &sent)).expect("a signer");
        }
        let seconds = start.elapsed().as_secs_f64();
        p.finish(&mut |f| on_frame(f, &sent)).expect("a signer");
        let (n, signatures) = (sent.len(), counters.counter("signatures").get());
        delays.sort();
        let at = |q: f64| format!("{:.0} µs", delays[((n - 1) as f64 * q) as usize].as_secs_f64() * 1e6);
        println!(
            "{:>14.0}{:>14.0}{:>16.1}{:>16.1}{:>14}{:>14}",
            n as f64 / seconds,
            signatures as f64 / seconds,
            n as f64 / signatures as f64,
            bytes as f64 / n as f64 - MESSAGE as f64,
            at(0.5),
            at(0.99)
        );
    }
}

/// Many threads that need signatures from the same key.
pub fn sharing() {
    println!("Statements from several threads, each waiting for its proof, with one ML-DSA-65 key:\n");
    println!(
        "{:>10}{:>16}{:>16}{:>18}{:>16}",
        "threads", "statements/s", "signatures/s", "statements each", "bytes each"
    );
    let d = domain("bench");
    for threads in [1usize, 8, 64, 512] {
        let counters = Counters::new();
        let batcher = Batcher::new(d.clone(), Watched::new(key(ML_DSA_65), &counters, "signatures"), 10_000);
        let start = Instant::now();
        let bytes: usize = thread::scope(|s| {
            let work = |t: usize| {
                let (batcher, d) = (&batcher, &d);
                move || {
                    let (mut n, mut bytes) = (0u64, 0);
                    while start.elapsed() < Duration::from_millis(700) {
                        let content = [t.to_be_bytes(), (n as usize).to_be_bytes()].concat();
                        bytes += batcher.prove(&d.statement(Kind::Message, &content)).expect("a proof").len();
                        n += 1;
                    }
                    (n, bytes)
                }
            };
            let all: Vec<_> = (0..threads).map(|t| s.spawn(work(t))).collect();
            let all: Vec<_> = all.into_iter().map(|h| h.join().expect("a result")).collect();
            let done = counters.counter("statements");
            all.iter().for_each(|(n, _)| done.add(*n));
            all.iter().map(|(_, b)| b).sum()
        });
        let seconds = start.elapsed().as_secs_f64();
        let (n, signatures) = (counters.counter("statements").get(), counters.counter("signatures").get());
        println!(
            "{threads:>10}{:>16.0}{:>16.0}{:>18.1}{:>16.0}",
            n as f64 / seconds,
            signatures as f64 / seconds,
            n as f64 / signatures as f64,
            bytes as f64 / n as f64
        );
    }
}

/// Requests that stand alone, where every one has to bring its proof.
pub fn requests() {
    let place = Place::new(modules(), domain("bench")).with_clock(|| 5);
    let (d, id) = (&place.domain, Id::Number(ML_DSA_65));
    let statement = d.statement(Kind::Message, b"GET /");
    println!(
        "A request that stands alone. The main key is ML-DSA-65. It gave its word to an Ed25519 key for a while.\n"
    );
    println!("{:<58}{:>10}{:>18}", "", "check", "bytes of proof");
    let main = key(ML_DSA_65);
    let (content, name, inner) = {
        let worker = key(ED25519);
        let name = worker.authority().to_vec();
        (d.grant_content(main.authority(), &name, 0, 9, 0), name, worker)
    };
    let evidence = main.prove(&d.statement(Kind::Grant, &content)).expect("a signature");
    let mut registry = Registry::new();
    let change = place.world().record(main.authority(), &d.id(&name), 0, 9, &evidence).expect("a grant");
    registry.apply(d, &change);
    registry.apply(d, &Change::Known { authority: name });
    let hash = place.modules.hash(Id::Number(SHA_256)).expect("known").clone();
    let cached =
        Cached::new(place.modules.key(id).expect("known").clone(), hash, 1000, Counters::new().counter("hits"));
    let with_cache = (*place.modules).clone().with_key(id, cached);

    let direct = main.prove(&statement).expect("a signature");
    let proof = inner.prove(&statement).expect("a signature");
    let short = proofs::recorded(&d.id(inner.authority()), 0, 9, &proof);
    let long = proofs::granted(inner.authority(), 0, 9, &evidence, &proof).expect("a proof");
    let cases = [
        ("signed with ML-DSA-65", &place.modules as &Modules, &Nothing as &dyn Memory, &direct),
        ("signed with Ed25519, the grant is shown every time", &place.modules, &Nothing, &long),
        ("the same, but the reader remembers valid signatures", &with_cache, &Nothing, &long),
        ("the same, but the grant was recorded before", &place.modules, &registry, &short),
    ];
    for (name, modules, memory, proof) in cases {
        let w = World { modules, memory, ..place.world() };
        let t = time(|| assert!(w.verify(main.authority(), &statement.digest, proof).is_ok()));
        println!("{name:<58}{:>10}{:>18}", micro(t), proof.len());
    }
}
