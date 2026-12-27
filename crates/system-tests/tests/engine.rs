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
    let tickets: Vec<_> = (0..500u16).map(|i| batcher.submit(Kind::Message, i.to_be_bytes().to_vec())).collect();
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
    let mut tickets: Vec<_> = (0..4u8).map(|i| batcher.submit(Kind::Message, vec![i])).collect();
    assert_eq!(tickets.pop().unwrap().wait(), Err(Refusal::Busy));
    assert!(tickets.iter_mut().all(|t| t.take().is_none()));
    assert_eq!((batcher.poll(), batcher.poll(), count.load(Relaxed)), (3, 0, 1));
    assert!(tickets.into_iter().all(|t| t.wait().is_ok()));
    assert!(batcher.prove(&p.domain.statement(Kind::Message, b"x")).is_ok(), "it polls itself");
    broken.store(true, Relaxed);
    assert_eq!(batcher.prove(&p.domain.statement(Kind::Message, b"x")), Err(Refusal::NotSigned));
    let left = batcher.submit(Kind::Message, vec![]);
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
    let tickets = kinds.map(|k| batcher.submit(k, vec![1]));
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
        let (a, b) = (batcher.submit(Kind::Message, vec![1]), batcher.submit(Kind::Message, vec![2]));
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
            let i = Invitation::new(&p.domain, &p.modules, Some(&me), 9, [0; 32], offers.as_slice()).unwrap();
            let answer = Asked::read(&p.domain, i.frame()).unwrap().accept(&p.world()).unwrap();
            let t = terms(order, window);
            let (mut publisher, open) = Publisher::open(&p.domain, &*signer, signer.clone(), &t, Some(answer)).unwrap();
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

#[test]
fn patience_saves_signatures() {
    let p = place();
    let (signer, count, _) = slow(ED25519, 0);
    let signer = Arc::new(Batcher::new(p.domain.clone(), signer, 100));
    let t = terms(Order::Every, 1000);
    let (publisher, _) = Publisher::open(&p.domain, &*signer, signer.clone(), &t, None).unwrap();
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
        let served = Served { name: "main".into(), signer: Box::new(signer), kinds };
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
    let tickets: Vec<_> = (0..2000u32).map(|i| remote.submit(Kind::Message, i.to_be_bytes().to_vec())).collect();
    let refused = remote.submit(Kind::Grant, vec![1]);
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
    assert_eq!(remote.submit(Kind::Message, vec![0; 1 << 24]).wait().err(), None, "long, but not too long");
    assert_eq!(remote.submit(Kind::Message, vec![0; 1 << 25]).wait(), Err(Refusal::TooLong));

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
    let dir = scratch("again");
    let path = dir.join("socket");
    let (send, receive) = std::sync::mpsc::channel();
    let fake = |path: PathBuf| {
        let listener = Server::bind(&path).unwrap();
        let send = send.clone();
        // It says which key it has, then takes one request and hangs up without an answer.
        thread::spawn(move || {
            use std::io::{Read, Write};
            let (mut s, _) = listener.accept().unwrap();
            let mut head = [0; 6];
            s.read_exact(&mut head).unwrap();
            s.write_all(&[0, 0, 0, 13, 1, 0, 1, b'k', 0, 0, 2, 1, 2]).unwrap();
            let (mut s, _) = listener.accept().unwrap();
            s.read_exact(&mut head).unwrap();
            send.send(()).unwrap();
        });
    };
    fake(path.clone());
    let remote = Remote::new(&path, "k").unwrap();
    let t = remote.submit(Kind::Message, vec![1]);
    receive.recv().unwrap();
    assert_eq!(t.wait(), Err(Refusal::Gone));
    let p = place();
    let signer = key(ED25519);
    let _ = fs::remove_file(&path);
    assert_eq!(remote.submit(Kind::Message, vec![2]).wait(), Err(Refusal::Gone));
    let server = Server::new(
        &p.domain,
        vec![Served { name: "k".into(), signer: Box::new(signer), kinds: vec![Kind::Message] }],
        9,
        Counters::new(),
    );
    let listener = Server::bind(&path).unwrap();
    thread::spawn(move || server.serve(&listener));
    assert!(remote.submit(Kind::Message, vec![3]).wait().is_ok());
}

#[test]
fn a_store_remembers() {
    let p = place();
    let path = scratch("store").join("changes");
    let author = key(ED25519);
    let content = p.domain.grant_content(author.authority(), b"somebody", 0, 9, 0);
    let digest = p.domain.statement(Kind::Grant, &content).digest;
    let request = author.prove(&p.domain.statement(Kind::Revoke, &digest)).unwrap();
    let all = author.prove(&p.domain.statement(Kind::RevokeAll, &p.domain.revoke_all_content(author.authority(), 0)));
    {
        let store = Arc::new(Store::open(p.domain.clone(), &path).unwrap());
        let p = p.clone().with_memory(store.clone());
        let before = store.version();
        store.apply(&p.world().revoke(author.authority(), Kind::Grant, &content, &request).unwrap()).unwrap();
        assert_ne!(store.version(), before);
        store.apply(&p.world().revoke_all(author.authority(), &all.unwrap()).unwrap()).unwrap();
        store.apply(&Change::Known { authority: b"abc".to_vec() }).unwrap();
        store.apply(&Change::Status { digest: p.domain.id(b"x"), status: Status::Recorded }).unwrap();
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
        assert_eq!(fs::read_to_string(&path).unwrap(), whole);
    }
    for wrong in ["revoked zz\n", "forget 00\n", "epoch 00 x\n", "revoked 00 00\n", "\n"] {
        fs::write(&path, format!("{whole}{wrong}")).unwrap();
        assert!(Store::open(p.domain.clone(), &path).is_err(), "{wrong}");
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
    let proofs: Vec<_> = [b"a", b"b", b"c"]
        .iter()
        .map(|c| p.domain.statement(Kind::Message, *c))
        .map(|s| (s.digest, signer.prove(&s).unwrap()))
        .collect();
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
