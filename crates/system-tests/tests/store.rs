//! One store file for several programs at the same time, and what is left of it when a program or a disk fails.

use std::{
    collections::BTreeSet,
    env, fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use hapteron::*;
use hapteron_engine::{Store, clock};
use hapteron_system_tests::Dice;

const DAY: u64 = 86_400;

fn domain() -> Domain {
    hapteron_system_tests::domain(&hapteron_awslc::modules())
}

fn open(path: &Path) -> Store {
    Store::open(domain(), path).unwrap()
}

fn scratch(name: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("hapteron-store-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir.join("store")
}

fn digest(n: usize) -> Digest {
    domain().id(&n.to_be_bytes())
}

fn revoked(n: usize) -> Change {
    Change::Revoked { digest: digest(n) }
}

/// A grant to an authority of so many bytes.
fn recorded(n: usize, until: u64, length: usize) -> Change {
    Change::Recorded { digest: digest(n), until, grantee: [&n.to_be_bytes()[..], &vec![7; length]].concat() }
}

/// Wait until something is true. On a busy machine this can take longer than it should.
fn soon(what: &str, mut is: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is() {
        assert!(start.elapsed() < Duration::from_secs(20), "never: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// Another process with a [`worker`] in it.
fn start(task: &str, path: &Path, first: usize) -> Child {
    let program = env::current_exe().unwrap();
    // After this signal is ignored, a file that gets too long is an error, as on a full disk. The unit is 512 bytes.
    let shell = if task == "fill" { "trap '' XFSZ; ulimit -f 64; exec \"$0\" \"$@\"" } else { "exec \"$0\" \"$@\"" };
    let mut command = Command::new("/bin/sh");
    command.args(["-c", shell]).arg(program).args(["--exact", "worker", "--nocapture"]);
    command.env("HAPTERON_TASK", task).env("HAPTERON_STORE", path).env("HAPTERON_FIRST", first.to_string());
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit()).spawn().unwrap()
}

/// The numbers that a worker printed.
fn numbers(worker: &mut Child) -> impl Iterator<Item = usize> + use<> {
    BufReader::new(worker.stdout.take().unwrap()).lines().map_while(Result::ok).filter_map(|l| l.parse().ok())
}

/// This is no test, but what the tests here do in other processes.
#[test]
fn worker() {
    let Ok(task) = env::var("HAPTERON_TASK") else { return };
    let path = PathBuf::from(env::var("HAPTERON_STORE").unwrap());
    let first: usize = env::var("HAPTERON_FIRST").unwrap().parse().unwrap();
    let store = open(&path);
    match &task[..] {
        "write" => (first..first + 30).for_each(|n| {
            store.apply(&revoked(n)).unwrap();
            store.apply(&recorded(1000 + n, clock() + DAY, 2000)).unwrap();
        }),
        // Nearly all of this can be dropped, so the file is replaced again and again.
        "for ever" => {
            for n in first.. {
                store.apply(&recorded(1_000_000 + n, 1, 4000)).unwrap();
                store.apply(&revoked(n)).unwrap();
                println!("{n}");
            }
        }
        "fill" => {
            store.apply(&Change::Epoch { authority: digest(9), epoch: 1 }).unwrap();
            let error = (first..).find_map(|n| store.apply(&recorded(n, 1, 2000)).err()).unwrap();
            assert!(error.to_string().contains(path.to_str().unwrap()), "{error}");
            assert!(store.apply(&revoked(1)).is_err());
            assert_eq!(store.status(&digest(1)), Status::Revoked, "it counts here all the same");
            println!("1");
            std::io::stdin().read_line(&mut String::new()).unwrap(); // now there is room again
            store.apply(&revoked(2)).unwrap();
        }
        _ => unreachable!(),
    }
}

#[test]
fn several_programs_write_to_one_file() {
    let path = scratch("several");
    let store = open(&path);
    let mut workers: Vec<_> = (0..4).map(|w| start("write", &path, w * 100)).collect();
    assert!(workers.iter_mut().all(|w| w.wait().unwrap().success()));
    let all = (0..4).flat_map(|w| w * 100..w * 100 + 30);
    soon("all changes count here", || {
        all.clone()
            .all(|n| store.status(&digest(n)) == Status::Revoked && store.status(&digest(1000 + n)) == Status::Recorded)
    });
    let content = fs::read_to_string(&path).unwrap();
    assert_eq!((content.lines().count(), content.lines().collect::<BTreeSet<_>>().len()), (240, 240));
}

/// The path can be a link to the file. It stays one, also when the file is replaced.
#[test]
fn a_link_to_the_file() {
    let link = scratch("link");
    let path = link.with_file_name("elsewhere");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    let store = open(&link);
    store.apply(&revoked(1)).unwrap();
    store.apply(&recorded(2, 1, 10)).unwrap(); // this ended long ago, so whoever opens the file next writes it again
    let before = fs::metadata(&path).unwrap().ino();
    open(&link).apply(&revoked(3)).unwrap();
    assert_ne!(fs::metadata(&path).unwrap().ino(), before);
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!([&link, &path].iter().all(|p| open(p).status(&digest(3)) == Status::Revoked));
}

#[test]
fn what_one_program_writes_counts_in_the_others() {
    let path = scratch("others");
    let (a, b, c) = (open(&path), open(&path), Store::read_only(domain(), &path).unwrap());
    let before = (b.version(), c.version());
    a.apply(&recorded(1, clock() + 100, 10)).unwrap();
    let grantee = [&1usize.to_be_bytes()[..], &[7; 10]].concat();
    soon("the grant", || [&b, &c].iter().all(|s| s.status(&digest(1)) == Status::Recorded));
    assert_eq!(c.known(&domain().id(&grantee)), Some(grantee));
    assert_eq!((b.version(), c.version()), before, "readers need not look again because of a grant");
    a.apply(&Change::Epoch { authority: digest(9), epoch: 3 }).unwrap();
    a.apply(&revoked(1)).unwrap();
    // This is all that a reader asks for with every message.
    soon("a new version", || b.version() != before.0 && c.version() != before.1);
    soon("the epoch and the revocation", || {
        [&b, &c].iter().all(|s| s.epoch(&digest(9)) == 3 && s.status(&digest(1)) == Status::Revoked)
    });
    let error = c.apply(&revoked(2)).unwrap_err();
    assert!(error.to_string().contains("only read"), "{error}");
    assert_eq!((fs::read_to_string(&path).unwrap().lines().count(), a.status(&digest(2))), (3, Status::Unknown));
    let error = Store::read_only(domain(), path.with_extension("missing")).err().unwrap();
    assert!(error.to_string().contains("store.missing"), "{error}");
}

#[test]
fn the_same_change_is_written_once() {
    let path = scratch("once");
    let (a, b, until) = (open(&path), open(&path), clock() + 100);
    for _ in 0..100 {
        for store in [&a, &b] {
            store.apply(&recorded(1, until, 10)).unwrap();
            store.apply(&revoked(2)).unwrap();
            store.apply(&Change::Epoch { authority: digest(9), epoch: 1 }).unwrap();
        }
    }
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 3);
}

/// What was revoked before a program was killed stays revoked, also if that was while it replaced the file.
#[test]
fn programs_are_killed() {
    let path = scratch("killed");
    let (mut dice, mut first, mut all, mut files) = (Dice::new(7), 0, Vec::new(), Vec::new());
    for _ in 0..12 {
        let mut workers = [start("for ever", &path, first), start("for ever", &path, first + 100_000)];
        let mut done: Vec<_> = workers.iter_mut().map(numbers).collect();
        assert!(done.iter_mut().all(|n| n.next().is_some()), "both have begun");
        thread::sleep(Duration::from_millis(dice.below(150) as u64));
        for w in &mut workers {
            w.kill().unwrap();
            w.wait().unwrap();
        }
        all.extend([first, first + 100_000]);
        all.extend(done.into_iter().flatten());
        first += 1000;
        let store = open(&path);
        files.push(fs::File::open(&path).unwrap()); // as long as it is open, no other file gets its number
        assert!(all.iter().all(|n| store.status(&digest(*n)) == Status::Revoked));
    }
    let numbers: BTreeSet<_> = files.iter().map(|f| f.metadata().unwrap().ino()).collect();
    assert!(numbers.len() > 6, "the file was replaced again and again");
}

/// Whoever waited for the file while another program replaced it must not write to the old one.
#[test]
fn the_file_is_replaced_while_somebody_waits() {
    let path = scratch("waiting");
    let store = open(&path);
    store.apply(&revoked(1)).unwrap();
    let old = fs::File::open(&path).unwrap();
    old.lock().unwrap();
    thread::scope(|s| {
        let waiting = s.spawn(|| store.apply(&revoked(2)));
        thread::sleep(Duration::from_millis(300));
        fs::copy(&path, path.with_extension("copy")).unwrap();
        fs::rename(path.with_extension("copy"), &path).unwrap();
        old.unlock().unwrap();
        waiting.join().unwrap().unwrap();
    });
    assert_eq!([1, 2].map(|n| open(&path).status(&digest(n))), [Status::Revoked; 2]);
}

#[test]
fn there_is_no_more_room() {
    let path = scratch("full");
    let mut worker = start("fill", &path, 1000);
    let (mut input, mut output) = (worker.stdin.take().unwrap(), numbers(&mut worker));
    assert_eq!(output.next(), Some(1));
    let content = fs::read_to_string(&path).unwrap();
    assert!(content.ends_with('\n') && content.len() > 25_000, "only whole lines are left");
    let store = open(&path); // this drops the grants, because they ended long ago
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 1);
    assert_eq!((store.epoch(&digest(9)), store.status(&digest(1))), (1, Status::Unknown));
    input.write_all(b"\n").unwrap();
    assert!(worker.wait().unwrap().success());
    soon("both revocations", || [1, 2].iter().all(|n| store.status(&digest(*n)) == Status::Revoked));
}

#[test]
fn grants_that_ended_are_dropped() {
    let path = scratch("ended");
    let lasting = |store: &Store| {
        assert_eq!(store.status(&digest(1)), Status::Revoked);
        assert_eq!(store.status(&digest(2)), Status::Recorded, "it ended only an hour ago");
        assert_eq!((store.epoch(&digest(3)), store.known(&domain().id(b"abc"))), (5, Some(b"abc".to_vec())));
    };
    let a = open(&path);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    a.apply(&revoked(1)).unwrap();
    a.apply(&recorded(2, clock() - 3600, 10)).unwrap();
    a.apply(&Change::Epoch { authority: digest(3), epoch: 5 }).unwrap();
    a.apply(&Change::Known { authority: b"abc".to_vec() }).unwrap();
    a.apply(&recorded(4, clock() - 2 * DAY, 10)).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 5);

    // A program was stopped while it replaced the file, and left this.
    let left = path.with_extension("hapteron-new");
    fs::write(&left, "revo").unwrap();
    let before = fs::metadata(&path).unwrap();
    let b = open(&path);
    let now = fs::metadata(&path).unwrap();
    assert_eq!((now.mode(), now.uid(), now.gid()), (before.mode(), before.uid(), before.gid()));
    assert!(now.ino() != before.ino() && !left.exists());
    assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 4);
    lasting(&b);
    // The first one goes on with the new file.
    a.apply(&revoked(5)).unwrap();
    lasting(&a);
    soon("a change by the first one", || b.status(&digest(5)) == Status::Revoked);

    // The file does not grow for ever while it is in use either.
    for n in 100..300 {
        [&a, &b][n % 2].apply(&recorded(n, 1, 4000)).unwrap();
        assert!(fs::metadata(&path).unwrap().len() < 100_000);
    }
    soon("the end", || a.status(&digest(299)) == Status::Unknown && b.status(&digest(298)) == Status::Unknown);
    [&a, &b, &open(&path)].into_iter().for_each(lasting);
}

/// Earlier versions did not write down when a grant ends. It has to be recorded again.
#[test]
fn a_file_from_an_earlier_version() {
    let path = scratch("earlier");
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let old = format!("recorded {}\nknown {}\nrevoked {}\n", hex(&digest(1)), hex(b"abc"), hex(&digest(2)));
    fs::write(&path, &old).unwrap();
    let store = open(&path);
    assert_eq!((store.status(&digest(1)), store.status(&digest(2))), (Status::Unknown, Status::Revoked));
    assert_eq!(store.known(&domain().id(b"abc")), Some(b"abc".to_vec()));
    store.apply(&recorded(1, clock() + 100, 10)).unwrap();
    drop(store);
    assert_eq!(open(&path).status(&digest(1)), Status::Recorded);
}
