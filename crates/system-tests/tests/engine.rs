//! Threads, batches, remote keys and files.

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll, Wake, Waker},
    thread,
    time::Duration,
};

use hapteron::{numbers::*, *};
use hapteron_engine::*;
use hapteron_system_tests::{domain, key, terms};

/// A signer that takes its time, counts, and fails on request.
struct Slow {
    inner: Native,
    pause: Duration,
    count: Arc<AtomicUsize>,
    broken: Arc<AtomicBool>,
}

impl Signer for Slow {
    fn authority(&self) -> &[u8] {
        self.inner.authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        thread::sleep(self.pause);
        if self.broken.load(Relaxed) {
            return Err(Refusal::NotSigned);
        }
        self.count.fetch_add(1, Relaxed);
        self.inner.prove(statement)
    }
}

fn slow(id: i32, milliseconds: u64) -> (Slow, Arc<AtomicUsize>, Arc<AtomicBool>) {
    let (count, broken) = (Arc::<AtomicUsize>::default(), Arc::<AtomicBool>::default());
    let pause = Duration::from_millis(milliseconds);
    (Slow { inner: key(id), pause, count: count.clone(), broken: broken.clone() }, count, broken)
}

fn place() -> Place {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    Place::new(modules, d).with_clock(|| 5)
}

fn message<'a>(p: &Place, content: &'a [u8]) -> Statement<'a> {
    p.domain.statement(Kind::Message, content)
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("hapteron-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn few_signatures_for_many_threads() {
    let p = place();
    let (signer, count, _) = slow(ML_DSA_65, 5);
    let batcher = Batcher::new(p.domain.clone(), signer, 1000);
    let name = Signer::authority(&batcher).to_vec();
    thread::scope(|s| {
        for t in 0..8u8 {
            let (batcher, p, name) = (&batcher, &p, &name);
            s.spawn(move || {
                for i in 0..10u8 {
                    let content = [t, i];
                    let statement = p.domain.statement(Kind::Message, &content);
                    let proof = batcher.prove(&statement).unwrap();
                    assert_eq!(p.world().verify(name, &statement.digest, &proof), Ok(()));
                }
            });
        }
    });
    let n = count.load(Relaxed);
    assert!((10..=30).contains(&n), "{n} signatures for 80 statements");

    // whoever submits without waiting gets even more out of one signature
    let tickets: Vec<_> = (0..500u16).map(|i| batcher.submit(&message(&p, &i.to_be_bytes()))).collect();
    count.store(0, Relaxed);
    drop(batcher); // signs what is left
    for (i, t) in tickets.into_iter().enumerate() {
        let content = (i as u16).to_be_bytes();
        let digest = p.domain.statement(Kind::Message, &content).digest;
        assert_eq!(p.world().verify(&name, &digest, &t.wait().unwrap()), Ok(()));
    }
    assert!(count.load(Relaxed) <= 2);
}

#[test]
fn a_batcher_without_a_thread() {
    let p = place();
    let (signer, count, broken) = slow(ED25519, 0);
    let batcher = Batcher::manual(p.domain.clone(), signer, 3);
    let mut tickets: Vec<_> = (0..4u8).map(|i| batcher.submit(&message(&p, &[i]))).collect();
    assert_eq!(tickets.pop().unwrap().wait(), Err(Refusal::Busy));
    assert!(tickets.iter_mut().all(|t| t.take().is_none()));
    assert_eq!((batcher.poll(), batcher.poll(), count.load(Relaxed)), (3, 0, 1));
    assert!(tickets.into_iter().all(|t| t.wait().is_ok()));
    assert!(batcher.prove(&message(&p, b"x")).is_ok(), "it polls itself");
    broken.store(true, Relaxed);
    assert_eq!(batcher.prove(&message(&p, b"x")), Err(Refusal::NotSigned));
    let left = batcher.submit(&message(&p, b""));
    drop(batcher);
    assert_eq!(left.wait(), Err(Refusal::Gone));
}

/// A signer that is limited to one kind of statement cannot sign lists. It still works, with one signature for each.
#[test]
fn a_limited_signer_signs_one_by_one() {
    let p = place();
    let limited = Limited::to_kind(&p.domain, Id::Number(SHA_256), Kind::Checkpoint, Box::new(key(ED25519))).unwrap();
    let batcher = Batcher::manual(p.domain.clone(), limited, 9);
    let kinds = [Kind::Checkpoint, Kind::Message, Kind::Checkpoint];
    let tickets = kinds.map(|k| batcher.submit(&p.domain.statement(k, &[1])));
    batcher.poll();
    assert_eq!(tickets.map(|t| t.wait().err()), [None, Some(Refusal::NotAllowed), None]);
}

struct Unpark(thread::Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

#[test]
fn a_ticket_can_be_awaited() {
    let p = place();
    let batcher = Batcher::new(p.domain.clone(), slow(ED25519, 5).0, 9);
    let mut both = pin!(async {
        let (a, b) = (batcher.submit(&message(&p, &[1])), batcher.submit(&message(&p, &[2])));
        (a.await.is_ok(), b.await.is_ok())
    });
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let result = loop {
        match both.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(r) => break r,
            Poll::Pending => thread::park(),
        }
    };
    assert_eq!(result, (true, true));
}

/// All four kinds of streams, with a slow signer and with checks in another thread.
#[test]
fn streams_in_the_background() {
    let p = place();
    let me = key(ED25519);
    for (order, sealed, window) in [
        (Order::Every, false, 400),
        (Order::Every, true, 400),
        (Order::Every, true, 0),
        (Order::Any, true, 0),
        (Order::Any, false, 400),
    ] {
        for threads in [0, 1] {
            let (signer, count, broken) = slow(ML_DSA_65, 3);
            let signer = Arc::new(Batcher::new(p.domain.clone(), signer, 100));
            let offers = sealed.then_some((Id::Number(AES_256_GCM), Id::Number(X_WING)));
            let i = Invitation::new(&p.world(), Some(&me), 9, [0; 32], offers.as_slice()).unwrap();
            let answer = Asked::read(&p.domain, i.frame()).unwrap().accept(&p.world()).unwrap();
            let t = terms(order, window);
            let (mut publisher, open) = Publisher::open(p.clone(), &*signer, signer.clone(), &t, Some(answer)).unwrap();
            let e = Expect {
                author: Author::Known(SignLater::authority(&*signer)),
                me: Some(me.authority()),
                invitation: Some(&i),
                window: 400,
            };
            let mut follower = Follower::open(p.clone(), Pool::new(threads), &e, &open).unwrap();
            let (mut got, mut checkpoints) = (Vec::new(), Vec::new());
            let mut on_frame = |f: &[u8]| {
                let holds = order == Order::Any && !sealed;
                let mut f = f.to_vec();
                match follower.take(&mut f).unwrap() {
                    Received::Message { position, content } => got.push((position, content.to_vec(), true)),
                    Received::Unproven { position, content } => got.push((position, content.to_vec(), false)),
                    Received::Checkpoint(c) => checkpoints.push(c),
                    Received::End => assert_eq!(window, 0),
                }
                if holds {
                    follower.wait().unwrap(); // such messages cannot be read before their checkpoint
                } else {
                    follower.poll().unwrap();
                }
            };
            count.store(0, Relaxed);
            for i in 0..3000u32 {
                if window > 0 && i == 1000 {
                    broken.store(true, Relaxed);
                }
                let mut failures = 0;
                while let Err(e) = publisher.send(&i.to_be_bytes(), &mut on_frame) {
                    let e = if e == Refusal::CheckpointDue { publisher.wait(&mut on_frame).err() } else { Some(e) };
                    assert!(matches!(e, None | Some(Refusal::NotSigned)), "{e:?}");
                    failures += usize::from(e.is_some());
                    if failures > 1 {
                        broken.store(false, Relaxed);
                    }
                }
            }
            broken.store(false, Relaxed);
            while publisher.finish(&mut on_frame).is_err() {}
            follower.wait().unwrap();
            assert_eq!(got.len(), 3000);
            for (i, (position, content, proven)) in got.iter().enumerate() {
                assert_eq!((*position, &content[..]), (i as u64, &(i as u32).to_be_bytes()[..]));
                assert_eq!(*proven, sealed || order == Order::Any);
            }
            assert!(follower.reader().ended() || order == Order::Any && !sealed);
            let n = count.load(Relaxed);
            if window == 0 {
                assert_eq!((n, checkpoints.len()), (0, 0));
                continue;
            }
            assert!(n <= 30, "{n} signatures for 3000 messages");
            assert_eq!(checkpoints.iter().map(|c| c.count()).sum::<usize>(), 3000);
            if order == Order::Every {
                assert_eq!(follower.reader().proven(), 3000);
                let c = checkpoints.iter().find(|c| c.first() + c.count() as u64 > 1234).unwrap();
                let evidence = c.evidence(1234).unwrap();
                let author = SignLater::authority(&*signer);
                assert!(p.world().check_evidence(author, &1234u32.to_be_bytes(), &evidence).is_ok());
            }
        }
    }
}

/// A signer that says no, or that signs something else.
struct Moody {
    inner: Native,
    mood: Arc<AtomicUsize>,
}

const FINE: usize = 0;
const FAILS: usize = 1;

impl Signer for Moody {
    fn authority(&self) -> &[u8] {
        self.inner.authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        match self.mood.load(Relaxed) {
            FINE => self.inner.prove(statement),
            FAILS => Err(Refusal::NotSigned),
            _ => self.inner.prove(&message(&place(), b"something else")),
        }
    }
}

/// Without a signer, messages go on as long as there is room for them, and all of them are proven once it is back. A
/// proof that no reader would accept is not sent.
#[test]
fn messages_go_on_without_a_signer() {
    let p = place();
    for (mood, why) in [(FAILS, Refusal::NotSigned), (2, Refusal::BadSignature)] {
        let now = Arc::new(AtomicUsize::new(FINE));
        let signer = Moody { inner: key(ED25519), mood: now.clone() };
        let author = signer.authority().to_vec();
        let signer = Arc::new(Batcher::new(p.domain.clone(), signer, 100));
        let t = terms(Order::Every, 50);
        let (mut publisher, first) = Publisher::open(p.clone(), &*signer, signer.clone(), &t, None).unwrap();
        let mut frames = Vec::new();
        now.store(mood, Relaxed);
        for _ in 0..50 {
            publisher.send(b"x", &mut |f| frames.push(f.to_vec())).unwrap();
            thread::sleep(Duration::from_micros(200));
        }
        let mut nothing = |_: &[u8]| unreachable!("there is no signature");
        assert_eq!(publisher.wait(&mut nothing), Err(why), "this says what is wrong");
        while publisher.poll(&mut nothing) == Ok(()) {}
        assert!(matches!(publisher.send(b"x", &mut nothing), Err(e) if e == why || e == Refusal::CheckpointDue));
        now.store(FINE, Relaxed);
        while publisher.wait(&mut |f| frames.push(f.to_vec())).is_err() {}
        publisher.send(b"y", &mut |f| frames.push(f.to_vec())).unwrap();
        publisher.finish(&mut |f| frames.push(f.to_vec())).unwrap();

        let mut follower = Follower::open(p.clone(), Pool::new(0), &Expect::of(&author), &first).unwrap();
        for f in &mut frames {
            follower.take(f).unwrap();
            follower.poll().unwrap();
        }
        follower.wait().unwrap();
        assert_eq!((follower.reader().proven(), follower.reader().ended()), (51, true));
    }
    let (author, other) = (Batcher::new(p.domain.clone(), key(ED25519), 9), key(ED25519));
    let other = Arc::new(Batcher::new(p.domain.clone(), other, 9));
    let result = Publisher::open(p.clone(), &author, other, &terms(Order::Every, 50), None);
    assert_eq!(result.err(), Some(Refusal::OtherKey));
}

/// While one signature is checked, further checkpoints wait, and then only the newest one is checked. Each of them can
/// still be shown to others.
#[test]
fn every_checkpoint_is_good_evidence() {
    let (p, author, pool) = (place(), key(ED25519), Pool::new(1));
    let (mut source, first) = Source::open(&p.world(), &author, &terms(Order::Every, 100), None).unwrap();
    let mut follower = Follower::open(p.clone(), pool.clone(), &Expect::of(author.authority()), &first).unwrap();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let busy = pool.run(move || wait.recv().map_err(|_| Refusal::Gone));
    let mut claims = Vec::new();
    for round in 0..4 {
        for _ in 0..10 {
            let mut frame = vec![0; 1 + source.overhead()];
            source.data(b"x", &mut frame).unwrap();
            follower.take(&mut frame).unwrap();
        }
        let batch = source.cut(false).unwrap();
        let mut frame = source.checkpoint(&p.world(), &batch, &author.prove(&batch.statement()).unwrap()).unwrap();
        if round == 2 {
            *frame.last_mut().unwrap() ^= 1; // the signature is damaged on its way
        }
        let Received::Checkpoint(claim) = follower.take(&mut frame).unwrap() else { panic!("a checkpoint") };
        claims.push(claim);
    }
    assert_eq!(follower.reader().proven(), 0, "nothing can be checked yet");
    go.send(()).unwrap();
    busy.wait().unwrap();
    follower.wait().unwrap();
    assert_eq!(follower.reader().proven(), 40);
    for (claim, position) in claims.iter().zip([3, 13, 23, 33]) {
        let evidence = claim.evidence(position).unwrap();
        let shown = p.world().check_evidence(author.authority(), b"x", &evidence).map(|s| s.position);
        assert_eq!(shown, if position == 23 { Err(Refusal::BadSignature) } else { Ok(position) });
        assert_eq!(claim.check(&p.world()), shown.map(drop), "this says so before");
    }
}

#[test]
fn patience_saves_signatures() {
    let p = place();
    let (signer, count, _) = slow(ED25519, 0);
    let signer = Arc::new(Batcher::new(p.domain.clone(), signer, 100));
    let t = terms(Order::Every, 1000);
    let (publisher, _) = Publisher::open(p.clone(), &*signer, signer.clone(), &t, None).unwrap();
    let mut publisher = publisher.with_patience(Duration::from_secs(60));
    count.store(0, Relaxed);
    for _ in 0..499 {
        publisher.send(b"x", &mut |_| ()).unwrap();
    }
    thread::sleep(Duration::from_millis(20));
    assert_eq!(count.load(Relaxed), 0);
    publisher.finish(&mut |_| ()).unwrap();
    assert_eq!(count.load(Relaxed), 1);
}

#[test]
fn a_key_in_another_process() {
    let p = place();
    let dir = scratch("server");
    let path = dir.join("socket");
    let start = |signer: Slow, path: PathBuf| {
        let kinds = vec![Kind::Message, Kind::Open];
        let served = Served { name: "main".into(), signer: Box::new(signer), kinds, threads: 1 };
        let server = Server::new(&p.domain, vec![served], 5000, Counters::new());
        let listener = Server::bind(&path).unwrap();
        thread::spawn(move || server.serve(&listener));
    };
    let (signer, count, _) = slow(ML_DSA_65, 2);
    let name = signer.authority().to_vec();
    start(signer, path.clone());
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1, "nothing is left over");
    assert!(Server::bind(&path).is_err(), "there is one already");
    assert_eq!(Remote::keys(&path).unwrap(), [("main".to_string(), name.clone())]);
    assert!(Remote::new(&path, "other").is_err());

    let remote = Remote::new(&path, "main").unwrap();
    assert_eq!(Signer::authority(&remote), name);
    let tickets: Vec<_> = (0..2000u32).map(|i| remote.submit(&message(&p, &i.to_be_bytes()))).collect();
    let refused = remote.submit(&p.domain.statement(Kind::Grant, &[1]));
    for (i, t) in tickets.into_iter().enumerate() {
        let digest = p.domain.statement(Kind::Message, &(i as u32).to_be_bytes()).digest;
        assert_eq!(p.world().verify(&name, &digest, &t.wait().unwrap()), Ok(()));
    }
    assert_eq!(refused.wait(), Err(Refusal::NotAllowed));
    let n = count.load(Relaxed);
    assert!(n < 60, "{n} signatures for 2000 statements");
    let counters = Remote::counters(&path).unwrap();
    assert!(
        counters.contains("2000  statements") && counters.contains("1  refused: outside a restriction"),
        "{counters}"
    );
    assert_eq!(remote.prove(&message(&p, &vec![0; 1 << 24])).err(), None, "long, but not too long");
    assert_eq!(remote.prove(&message(&p, &vec![0; 1 << 25])), Err(Refusal::TooLong));

    // a server that was stopped leaves its socket behind, and the next one takes the place
    fs::remove_file(&path).unwrap();
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    assert!(path.exists());
    start(slow(ED25519, 0).0, path.clone());
    assert_ne!(Remote::keys(&path).unwrap()[0].1, name);
}

/// The server goes away and comes back. Whoever was waiting hears about it, and the next request finds the new one.
#[test]
fn a_remote_key_comes_back() {
    let (p, signer) = (place(), key(ED25519));
    let path = scratch("again").join("socket");
    let (send, receive) = std::sync::mpsc::channel();
    let listener = Server::bind(&path).unwrap();
    let authority = signer.authority();
    let keys = [&[0, 0, 0, 11 + authority.len() as u8, 2, 0, 1, b'k', 0, 0, authority.len() as u8], authority].concat();
    // This one says on both connections which key it has, then takes one request and hangs up without an answer.
    thread::spawn(move || {
        use std::io::{Read, Write};
        let mut head = [0; 6];
        let mut connect = || {
            let (mut s, _) = listener.accept().unwrap();
            s.read_exact(&mut head).unwrap();
            s.write_all(&keys).unwrap();
            s
        };
        connect();
        connect().read_exact(&mut [0; 6]).unwrap();
        send.send(()).unwrap();
    });
    let remote = Remote::new(&path, "k").unwrap();
    let t = remote.submit(&message(&p, &[1]));
    receive.recv().unwrap();
    assert_eq!(t.wait(), Err(Refusal::Gone));
    let _ = fs::remove_file(&path);
    assert_eq!(remote.prove(&message(&p, &[2])), Err(Refusal::Gone));
    let served = Served { name: "k".into(), signer: Box::new(signer), kinds: vec![Kind::Message], threads: 1 };
    let server = Server::new(&p.domain, vec![served], 9, Counters::new());
    let listener = Server::bind(&path).unwrap();
    thread::spawn(move || server.serve(&listener));
    assert!(remote.prove(&message(&p, &[3])).is_ok());
}

#[test]
fn a_store_remembers() {
    let p = place();
    let path = scratch("store").join("changes");
    let author = key(ED25519);
    let grant = Grant::new(&p.world(), &author, b"somebody", 0, 9).unwrap();
    let digest = p.domain.statement(Kind::Grant, &grant.content(&p.domain)).digest;
    let one = Revocation::new(&p.domain, &author, &grant.frame().unwrap()).unwrap();
    let all = Revocation::all(&p.world(), &author).unwrap();
    let recorded = Change::Recorded { digest: p.domain.id(b"x"), until: clock() + 100, grantee: b"somebody".to_vec() };
    {
        let store = Arc::new(Store::open(p.domain.clone(), &path).unwrap());
        let p = p.clone().with_memory(store.clone());
        let before = store.version();
        store.apply(&p.world().revoke(&one).unwrap()).unwrap();
        assert_ne!(store.version(), before);
        store.apply(&p.world().revoke(&all).unwrap()).unwrap();
        store.apply(&Change::Known { authority: b"abc".to_vec() }).unwrap();
        store.apply(&recorded).unwrap();
    }
    let whole = fs::read_to_string(&path).unwrap();
    assert_eq!(whole.lines().count(), 4);
    fs::write(&path, format!("{whole}revoked 0011")).unwrap(); // the machine stopped here
    for _ in 0..2 {
        let store = Store::open(p.domain.clone(), &path).unwrap();
        let id = p.domain.id(author.authority());
        assert_eq!((store.status(&digest), store.epoch(&id)), (Status::Revoked, 1));
        assert_eq!(store.status(&p.domain.id(b"x")), Status::Recorded);
        assert_eq!(store.known(&p.domain.id(b"abc")), Some(b"abc".to_vec()));
        assert_eq!(store.known(&p.domain.id(b"somebody")), Some(b"somebody".to_vec()));
        assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    }
    for wrong in ["revoked zz\n", "forget 00\n", "epoch 00 x\n", "revoked 00 00\n", "\n", "a part of another file"] {
        let content = format!("{whole}{wrong}");
        fs::write(&path, &content).unwrap();
        assert!(Store::open(p.domain.clone(), &path).is_err(), "{wrong}");
        assert_eq!(fs::read_to_string(&path).unwrap(), content, "it stays as it is");
    }
}

#[test]
fn valid_signatures_are_checked_once() {
    let counters = Counters::new();
    let p = place();
    let id = Id::Number(ML_DSA_44);
    let modules = watch_keys((*p.modules).clone(), &[(id, "ML-DSA-44")], &counters);
    let hash = modules.hash(Id::Number(SHA_256)).unwrap().clone();
    let cached = Cached::new(modules.key(id).unwrap().clone(), hash, 2, counters.counter("hits"));
    let modules = modules.with_key(id, cached);
    let signer = Watched::new(key(ML_DSA_44), &counters, "signatures");
    let w = World { modules: &modules, ..p.world() };
    let proofs: Vec<_> =
        [b"a", b"b", b"c"].iter().map(|c| message(&p, *c)).map(|s| (s.digest, signer.prove(&s).unwrap())).collect();
    let ask = |i: usize| w.verify(signer.authority(), &proofs[i].0, &proofs[i].1).is_ok();
    assert!((0..5).all(|_| ask(0)) && ask(1) && ask(0));
    assert!(ask(2) && ask(0), "the first one was forgotten and is checked again");
    for _ in 0..3 {
        assert!(w.verify(signer.authority(), &proofs[1].0, &proofs[2].1).is_err());
    }
    let count = |name| counters.counter(name).get();
    assert_eq!((count("hits"), count("ML-DSA-44 checks"), count("ML-DSA-44 checks, failed")), (5, 4, 3));
    assert_eq!(count("signatures"), 3);
    assert!(count("signatures, nanoseconds") > 0);
}

#[test]
fn work_that_panics_is_not_waited_for() {
    let pool = Pool::new(1);
    std::panic::set_hook(Box::new(|_| ()));
    let bad = pool.run(|| -> Result<(), Refusal> { panic!("on purpose") });
    assert_eq!(bad.wait(), Err(Refusal::Gone));
    let _ = std::panic::take_hook();
    assert_eq!(pool.run(|| Ok(7)).wait(), Ok(7), "the thread is still there");
}
