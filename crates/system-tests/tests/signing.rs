//! Keys in another process, and what happens when the server, its clients or its signers do not behave.

use std::{
    env, fs,
    io::{self, BufRead, BufReader, ErrorKind, Read, Write},
    iter, mem,
    net::Shutdown,
    os::unix::{
        fs::FileTypeExt,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    },
    thread,
    time::{Duration, Instant},
};

use hapteron::{numbers::*, *};
use hapteron_engine::*;
use hapteron_system_tests::{domain, key};

const LIMIT: Duration = Duration::from_millis(300);

fn place() -> Place {
    let modules = hapteron_awslc::modules();
    let d = domain(&modules);
    Place::new(modules, d)
}

fn scratch(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("hapteron-signing-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("socket")
}

fn soon(what: &str, mut is: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is() {
        assert!(start.elapsed() < Duration::from_secs(20), "never: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// A key that does something before each signature.
struct Before<F>(Native, F);

impl<F: Fn() + Send + Sync> Signer for Before<F> {
    fn authority(&self) -> &[u8] {
        self.0.authority()
    }
    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        self.1();
        self.0.prove(statement)
    }
}

/// Serve one key called `k` from this process.
fn serve(path: &Path, signer: impl Signer + 'static, threads: usize, change: impl FnOnce(Server) -> Server) {
    let served = Served { name: "k".into(), signer: Box::new(signer), kinds: vec![Kind::Message], threads };
    let server = change(Server::new(&place().domain, vec![served], 5000, Counters::new()));
    let listener = Server::bind(path).unwrap();
    thread::spawn(move || server.serve(&listener));
}

fn valid(p: &Place, authority: &[u8], content: &[u8], proof: &[u8]) -> bool {
    p.world().verify(authority, &p.domain.statement(Kind::Message, content).digest, proof).is_ok()
}

/// The request for all keys.
const KEYS: [u8; 6] = [0, 0, 0, 6, 2, 2];

/// Read an answer. `false`: the server has closed the connection.
fn answered(stream: &mut UnixStream) -> io::Result<bool> {
    let mut length = [0; 4];
    match stream.read(&mut length[..1]) {
        Ok(0) => return Ok(false),
        Err(e) if e.kind() == ErrorKind::ConnectionReset => return Ok(false),
        result => result?,
    };
    stream.read_exact(&mut length[1..])?;
    io::copy(&mut stream.take(u64::from(u32::from_be_bytes(length)) - 4), &mut io::sink())?;
    Ok(true)
}

/// Connect and ask for the keys. `None`: the server has closed the connection.
fn connected(path: &Path) -> Option<UnixStream> {
    let mut stream = UnixStream::connect(path).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
    stream.write_all(&KEYS).ok()?;
    answered(&mut stream).unwrap_or(false).then_some(stream)
}

/// End a connection, and wait until the server has closed it too.
fn end(mut stream: UnixStream) {
    stream.shutdown(Shutdown::Write).unwrap();
    assert!(!answered(&mut stream).unwrap());
}

/// Another process with a [`worker`] in it, which can have at most so many open files.
fn start(task: &str, path: &Path, key: &Path, files: usize) -> (Child, impl Iterator<Item = String> + use<>) {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", &format!("ulimit -n {files}; exec \"$0\" \"$@\"")]).arg(env::current_exe().unwrap());
    command.args(["--exact", "worker", "--nocapture"]).env("HAPTERON_TASK", task);
    command.env("HAPTERON_SOCKET", path).env("HAPTERON_KEY", key);
    let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines().map_while(Result::ok);
    assert!(lines.any(|l| l == "ready"), "the server has not started");
    (child, lines)
}

/// This is no test, but a server in another process.
#[test]
fn worker() {
    let Ok(task) = env::var("HAPTERON_TASK") else { return };
    let (id, private) = open_key_file(env::var("HAPTERON_KEY").unwrap()).unwrap();
    let signer = Box::new(hapteron_awslc::signer(id, &private).unwrap());
    let served = Served { name: task.clone(), signer, kinds: vec![Kind::Message], threads: 1 };
    let server = Server::new(&place().domain, vec![served], 5000, Counters::new()).with_connections(10_000);
    let listener = Server::bind(env::var("HAPTERON_SOCKET").unwrap()).unwrap();
    println!("ready");
    if task != "files" {
        server.serve(&listener);
    }
    thread::spawn(move || server.serve(&listener));
    let line = || io::stdin().read_line(&mut String::new()).unwrap();
    line();
    let files: Vec<_> = iter::from_fn(|| fs::File::open("/dev/null").ok()).collect();
    println!("{} files", files.len());
    line();
    drop(files);
    line();
}

#[test]
fn nobody_signs_for_another_domain() {
    let (p, path) = (place(), scratch("domain"));
    let other = p.modules.domain(Id::Number(SHA_256), b"another one").unwrap();
    let batcher = Batcher::new(p.domain.clone(), key(ED25519), 9);
    assert_eq!(batcher.prove(&other.statement(Kind::Message, b"x")), Err(Refusal::OtherPlace));
    assert!(batcher.prove(&p.domain.statement(Kind::Message, b"x")).is_ok());
    serve(&path, key(ED25519), 1, |s| s);
    let remote = Remote::new(&path, "k").unwrap();
    assert_eq!(remote.prove(&other.statement(Kind::Message, b"x")), Err(Refusal::OtherPlace));
    assert!(remote.prove(&p.domain.statement(Kind::Message, b"x")).is_ok());
}

/// Whoever knows a key by its name must not get proofs of another key that has this name now.
#[test]
fn another_key_under_the_same_name() {
    let (p, path) = (place(), scratch("names"));
    let [old, new] = ["old", "new"].map(|name| {
        let file = path.with_extension(name);
        write_key_file(&file, ED25519, &hapteron_awslc::generate(ED25519).unwrap()).unwrap();
        file
    });
    let run = |name, key| start(name, &path, key, 256).0;
    let stop = |mut server: Child| {
        server.kill().unwrap();
        server.wait().unwrap();
    };
    let server = run("k", &old);
    let remote = Remote::new(&path, "k").unwrap();
    let authority = Signer::authority(&remote).to_vec();
    let ask = |n: u32| {
        let content = n.to_be_bytes();
        let result = remote.prove(&p.domain.statement(Kind::Message, &content));
        result.map(|proof| assert!(valid(&p, &authority, &content, &proof)))
    };
    assert_eq!(ask(1), Ok(()));

    // It is started again while nobody asks for anything.
    stop(server);
    let server = run("k", &new);
    assert_eq!([ask(2), ask(3)], [Err(Refusal::OtherKey); 2]);
    assert_eq!(Signer::authority(&remote), authority);
    stop(server);
    let server = run("other", &old);
    assert_eq!([ask(4), ask(5)], [Err(Refusal::UnknownAuthority); 2]);
    stop(server);
    assert_eq!(ask(6), Err(Refusal::Gone));
    let server = run("k", &old);
    assert_eq!([ask(7), ask(8)], [Ok(()); 2]);

    // Now somebody asks all the time.
    let (done, right) = (AtomicBool::new(false), AtomicUsize::new(0));
    thread::scope(|s| {
        for t in 0..4 {
            let (ask, done, right) = (&ask, &done, &right);
            s.spawn(move || {
                for n in iter::successors(Some(t), |n| Some(n + 4)).take_while(|_| !done.load(SeqCst)) {
                    match ask(1000 + n) {
                        Ok(()) => drop(right.fetch_add(1, SeqCst)),
                        Err(Refusal::OtherKey | Refusal::Gone) => thread::sleep(Duration::from_millis(1)),
                        Err(e) => panic!("{e}"),
                    }
                }
            });
        }
        let mut server = server;
        for key in [&new, &old, &new, &old] {
            thread::sleep(Duration::from_millis(50));
            stop(server);
            server = run("k", key);
        }
        let before = right.load(SeqCst);
        soon("the old key signs again", || right.load(SeqCst) > before + 100);
        done.store(true, SeqCst);
        stop(server);
    });
}

/// Too many open files are no reason to stop. The server closes one connection too many at once, so that its client hears
/// about it.
#[test]
fn files_run_out() {
    let path = scratch("files");
    let private = path.with_extension("key");
    write_key_file(&private, ED25519, &hapteron_awslc::generate(ED25519).unwrap()).unwrap();
    let (mut server, mut lines) = start("files", &path, &private, 64);
    let mut input = server.stdin.take().unwrap();
    let open: Vec<_> = (0..80).map_while(|_| connected(&path)).collect();
    assert!((20..50).contains(&open.len()), "{} connections with 64 files", open.len());
    let counters = Remote::counters(&path).unwrap_err();
    assert!(counters.to_string().contains("closed the connection"), "{counters}");
    open.into_iter().for_each(end);
    soon("there is room again", || connected(&path).map(end).is_some());

    // Now the rest of the program opens files, so that there are fewer than the server counted on.
    input.write_all(b"\n").unwrap();
    assert!(lines.next().unwrap().ends_with(" files"));
    // All three stay. Linux still accepts the first one, because it chooses the number of the file before it waits for a
    // connection. If there is no number, macOS closes the connection, and Linux lets it wait.
    let clients = [(); 3].map(|()| {
        let mut client = UnixStream::connect(&path).unwrap();
        client.set_read_timeout(Some(LIMIT)).unwrap();
        let _ = client.write_all(&KEYS).and_then(|()| answered(&mut client));
        client
    });
    drop(clients);
    input.write_all(b"\n").unwrap();
    soon("the server goes on", || connected(&path).is_some());
    let mut counters = String::new();
    soon("the counters", || Remote::counters(&path).is_ok_and(|c| !mem::replace(&mut counters, c).is_empty()));
    let failed = counters.lines().find(|l| l.ends_with("  connections, failed")).unwrap();
    assert!(!failed.trim().starts_with("0 "), "{counters}");
    drop(input);
    assert!(server.wait().unwrap().success());
}

#[test]
fn connections_have_a_limit() {
    let path = scratch("limit");
    serve(&path, key(ED25519), 1, |s| s.with_connections(2));
    let (a, b) = (connected(&path), connected(&path));
    assert!(a.is_some() && b.is_some() && connected(&path).is_none() && connected(&path).is_none());
    drop(a);
    soon("there is room again", || {
        Remote::counters(&path).is_ok_and(|counters| counters.contains("2  connections, at most"))
    });
}

#[test]
fn only_a_socket_without_a_server_is_replaced() {
    let path = scratch("bind");
    let error = |path: &Path| {
        let e = Server::bind(path).unwrap_err();
        assert!(e.to_string().contains(path.to_str().unwrap()), "{e}");
        e.kind()
    };
    fs::write(&path, "a private key").unwrap();
    assert_eq!(error(&path), ErrorKind::AlreadyExists);
    assert_eq!(fs::read_to_string(&path).unwrap(), "a private key");
    let link = path.with_extension("link");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(error(&link), ErrorKind::AlreadyExists);
    assert_eq!(error(path.parent().unwrap()), ErrorKind::AlreadyExists);
    assert_eq!(error(&path.join("nowhere")), ErrorKind::NotADirectory);

    fs::remove_file(&path).unwrap();
    let first = Server::bind(&path).unwrap();
    assert_eq!(error(&path), ErrorKind::AddrInUse);
    drop(first);
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket(), "it was left behind");
    drop(Server::bind(&path).unwrap());
    drop(UnixListener::bind(path.with_extension("other")).unwrap());
    Server::bind(path.with_extension("other")).unwrap();
}

#[test]
fn slow_clients_are_not_waited_for() {
    let path = scratch("slow");
    serve(&path, key(ED25519), 1, |s| s.with_limit(LIMIT));

    // Between requests, there is no limit.
    let mut patient = connected(&path).unwrap();
    thread::sleep(3 * LIMIT);
    patient.write_all(&KEYS).unwrap();
    assert!(answered(&mut patient).unwrap());

    // This one begins a request and stops.
    let mut stuck = connected(&path).unwrap();
    stuck.write_all(&KEYS[..3]).unwrap();
    assert!(!answered(&mut stuck).unwrap());

    // This one goes on, but would need too long. The rest of the request comes in single bytes.
    let mut slow = connected(&path).unwrap();
    slow.write_all(&[0, 1, 0, 0, 2, 1]).unwrap();
    let start = Instant::now();
    while slow.write_all(&[0]).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(10));
        thread::sleep(LIMIT / 10);
    }
    assert!(start.elapsed() > LIMIT / 2);
}

/// If nobody reads the answers, the connection ends, and there is room for another client.
#[test]
fn a_client_that_does_not_read() {
    let path = scratch("unread");
    serve(&path, key(ED25519), 1, |s| s.with_limit(LIMIT).with_connections(1));
    let mut client = connected(&path).unwrap();
    client.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
    let requests = KEYS.repeat(1000);
    let error = iter::repeat_with(|| client.write_all(&requests)).find_map(Result::err).unwrap();
    assert!(matches!(error.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset), "{error}");
    soon("another client", || connected(&path).is_some());
}

#[test]
fn a_signer_that_panics() {
    let (p, path) = (place(), scratch("panic"));
    let bad = Arc::new(AtomicBool::new(false));
    let panics = bad.clone();
    let signer = Before(key(ED25519), move || assert!(!panics.load(SeqCst), "on purpose"));
    let authority = signer.authority().to_vec();
    serve(&path, signer, 1, |s| s);
    let remote = Remote::new(&path, "k").unwrap();
    let ask = || {
        let tickets: Vec<_> = (0..50u8).map(|n| remote.submit(&p.domain.statement(Kind::Message, &[n]))).collect();
        tickets.into_iter().map(Ticket::wait).collect::<Vec<_>>()
    };
    bad.store(true, SeqCst);
    std::panic::set_hook(Box::new(|_| ()));
    assert!(ask().iter().all(|r| *r == Err(Refusal::NotSigned)));
    let _ = std::panic::take_hook();
    bad.store(false, SeqCst);
    assert!(ask().iter().zip(0u8..).all(|(r, n)| valid(&p, &authority, &[n], r.as_ref().unwrap())));
}

/// Chains cannot check lists. A client can ask for a signature of its own for everything, while others share theirs.
#[test]
fn signatures_that_are_no_lists() {
    let (p, path) = (place(), scratch("alone"));
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    let signer = Before(key(ED25519), move || {
        counted.fetch_add(1, SeqCst);
        thread::sleep(Duration::from_millis(2));
    });
    let authority = signer.authority().to_vec();
    serve(&path, signer, 1, |s| s);
    let (shared, alone) = (Remote::new(&path, "k").unwrap(), Remote::new(&path, "k").unwrap().alone());
    let tickets: Vec<_> = (0..100u8)
        .map(|n| {
            let remote = if n % 2 == 0 { &alone } else { &shared };
            remote.submit(&p.domain.statement(Kind::Message, &[n]))
        })
        .collect();
    let proofs: Vec<_> = tickets.into_iter().map(|t| t.wait().unwrap()).collect();
    assert!(proofs.iter().zip(0u8..).all(|(proof, n)| valid(&p, &authority, &[n], proof)));
    // The first byte says what a proof is: 0 for a signature of the statement itself.
    assert!(proofs.iter().step_by(2).all(|proof| proof[0] == 0));
    let n = count.load(SeqCst);
    assert!((51..90).contains(&n), "{n} signatures");
}

#[test]
fn several_signatures_at_the_same_time() {
    let (p, path) = (place(), scratch("threads"));
    let inside = Arc::new(AtomicUsize::new(0));
    let arrived = inside.clone();
    let signer = Before(key(ED25519), move || {
        arrived.fetch_add(1, SeqCst);
        soon("four signatures", || arrived.load(SeqCst) >= 4);
    });
    serve(&path, signer, 4, |s| s);
    let remote = Remote::new(&path, "k").unwrap().alone();
    let tickets = [1, 2, 3, 4].map(|n| remote.submit(&p.domain.statement(Kind::Message, &[n])));
    assert!(tickets.into_iter().all(|t| t.wait().is_ok()));
    assert_eq!(inside.load(SeqCst), 4);
}
