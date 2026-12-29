//! A process that becomes two with `fork`. Each of them goes on with threads and a connection of its own, and does not
//! disturb the other one.

use std::{
    env, fs, thread,
    time::{Duration, Instant},
};

use hapteron::{numbers::*, *};
use hapteron_engine::*;
use hapteron_system_tests::{domain, key};

unsafe extern "C" {
    fn fork() -> i32;
    fn waitpid(process: i32, status: *mut i32, options: i32) -> i32;
    fn kill(process: i32, signal: i32) -> i32;
    fn _exit(code: i32) -> !;
}

/// Run something in a child, and something else here at the same time.
fn both(child: impl FnOnce(), parent: impl FnOnce()) {
    let process = unsafe { fork() };
    if process == 0 {
        // The test harness must not go on in the child.
        let fine = std::panic::catch_unwind(std::panic::AssertUnwindSafe(child)).is_ok();
        unsafe { _exit(i32::from(!fine)) }
    }
    assert!(process > 0);
    parent();
    let (start, mut status) = (Instant::now(), 0);
    while unsafe { waitpid(process, &mut status, 1) } == 0 {
        if start.elapsed() > Duration::from_secs(20) {
            unsafe { kill(process, 9) };
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(status, 0, "the child has failed, or waited for ever");
}

/// Get proofs, and look whether each one is for its statement.
fn use_it(p: &Place, signer: &dyn Signer, first: u32) {
    for n in first..first + 300 {
        let content = n.to_be_bytes();
        let statement = p.domain.statement(Kind::Message, &content);
        let proof = signer.prove(&statement).expect("a proof");
        p.world().verify(signer.authority(), &statement.digest, &proof).expect("a proof of this statement");
    }
}

/// This is one test, because a second thread of the harness could be in the middle of something at the moment of a `fork`.
#[test]
fn both_processes_go_on() {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    let p = Place::new(modules, d.clone());
    let dir = env::temp_dir().join(format!("hapteron-fork-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("socket");
    let kinds = vec![Kind::Message];
    let served = Served { name: "k".into(), signer: Box::new(key(ED25519)), kinds, threads: 1 };
    let server = Server::new(&d, vec![served], 100, Counters::new());
    let listener = Server::bind(&path).unwrap();
    thread::spawn(move || server.serve(&listener));

    let batcher = Batcher::new(d.clone(), key(ED25519), 100);
    let remote = Remote::new(&path, "k").unwrap();
    let signers: [&dyn Signer; 2] = [&batcher, &remote];
    signers.iter().for_each(|s| use_it(&p, *s, 0));
    let twice = |first| signers.iter().for_each(|s| use_it(&p, *s, first));
    both(|| twice(1000), || twice(2000));
    both(
        || {
            twice(3000);
            both(|| twice(4000), || twice(5000)); // a child of the child
            twice(6000);
        },
        || twice(7000),
    );

    // The child gives back what it has, and that takes nothing away from the parent.
    let connections = || {
        let counters = Remote::counters(&path).unwrap();
        let line = counters.lines().find(|l| l.ends_with("  connections")).unwrap().to_owned();
        line.trim().split(' ').next().unwrap().parse::<u32>().unwrap()
    };
    let before = connections();
    let (batcher, remote) = (std::cell::Cell::new(Some(batcher)), std::cell::Cell::new(Some(remote)));
    both(|| drop((batcher.take(), remote.take())), || ());
    let (batcher, remote) = (batcher.take().unwrap(), remote.take().unwrap());
    use_it(&p, &remote, 8000);
    use_it(&p, &batcher, 8000);
    assert_eq!(connections(), before + 1, "only the one that asks for the counters is new");

    let pool = Pool::new(1);
    let work = || assert_eq!(pool.run(|| Ok(7)).wait(), Ok(7));
    work();
    both(work, work);

    let store = Store::open(d.clone(), dir.join("store")).unwrap();
    let revoke = |n: u8| store.apply(&Change::Revoked { digest: d.id(&[n]) }).unwrap();
    let wait = |n: u8| {
        let start = Instant::now();
        while store.status(&d.id(&[n])) != Status::Revoked {
            assert!(start.elapsed() < Duration::from_secs(10), "what the other one has written is missing");
            thread::sleep(Duration::from_millis(5));
        }
    };
    revoke(0);
    both(
        || {
            revoke(1);
            wait(2);
        },
        || {
            revoke(2);
            wait(1);
        },
    );
    fs::remove_dir_all(&dir).unwrap();
}
