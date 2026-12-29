//! The sample `log`. It goes on wherever its writer was stopped, and shows when something was changed or taken out.

use std::{
    env, fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
};

use hapteron::{BEFORE, Header, Signer, Type, numbers::ED25519};
use hapteron_engine::write_key_file;

struct Log {
    dir: PathBuf,
    authority: String,
}

struct Result {
    fine: bool,
    out: String,
    err: String,
}

impl Log {
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("hapteron-log-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let private = hapteron_awslc::generate(ED25519).unwrap();
        write_key_file(dir.join("key"), ED25519, &private).unwrap();
        let key = hapteron_awslc::signer(ED25519, &private).unwrap();
        Log { dir, authority: key.authority().iter().map(|b| format!("{b:02x}")).collect() }
    }

    fn run(&self, arguments: &[&str], input: &str) -> Result {
        let mut command = Command::new(env!("CARGO_BIN_EXE_log"));
        command.args(arguments).current_dir(&self.dir);
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes()); // it may not want to read this
        let out = child.wait_with_output().unwrap();
        let text = |b| String::from_utf8(b).unwrap();
        Result { fine: out.status.success(), out: text(out.stdout), err: text(out.stderr) }
    }

    /// Add lines. The result is the name of the end.
    fn write(&self, lines: &str) -> String {
        let r = self.run(&["write", "log", "key"], lines);
        assert!(r.fine, "{}", r.err);
        r.err.trim().strip_prefix("the end is ").unwrap().to_owned()
    }

    fn check(&self) -> Result {
        self.run(&["check", "log", &self.authority], "")
    }

    fn content(&self) -> Vec<u8> {
        fs::read(self.dir.join("log")).unwrap()
    }

    fn set(&self, content: &[u8]) {
        fs::write(self.dir.join("log"), content).unwrap();
    }
}

/// Where the complete frames begin and end.
fn frames(log: &[u8]) -> Vec<(Type, &[u8])> {
    let (mut frames, mut rest) = (Vec::new(), log);
    while let Ok(Some(head)) = Header::read(rest)
        && let Some((frame, others)) = rest.split_at_checked(head.length as usize)
    {
        frames.push((head.kind, frame));
        rest = others;
    }
    frames
}

fn numbers(range: std::ops::Range<usize>) -> String {
    range.map(|n| format!("{n}\n")).collect()
}

/// The next number, and the same ones every time.
fn dice(state: &mut u64, below: usize) -> usize {
    *state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
    (*state >> 33) as usize % below
}

#[test]
fn a_log_goes_on() {
    let log = Log::new("on");
    let (one, first) = (log.write(&numbers(0..30)), log.content());
    let (two, second) = (log.write(&numbers(30..40)), log.content());
    let three = log.write(&numbers(40..90));
    let all = log.content();
    let r = log.check();
    assert!(r.fine && r.out == numbers(0..90) && r.err.contains(&three), "{}", r.err);
    for end in [&one, &two, &three] {
        assert!(log.run(&["check", "log", &log.authority, end], "").fine);
    }
    for n in ["0", "29", "30", "39", "40", "89"] {
        assert!(log.run(&["prove", "log", &log.authority, n], "").fine);
        assert!(log.dir.join(format!("log.{n}")).exists());
    }
    assert!(!log.run(&["prove", "log", &log.authority, "90"], "").fine);

    // Without the stream in the middle, or without the first one.
    let (middle, last) = (&second[first.len()..], &all[second.len()..]);
    for (part, lines) in [([&first, last].concat(), 30), ([middle, last].concat(), 0), ([last, &first].concat(), 0)] {
        log.set(&part);
        let r = log.check();
        assert!(!r.fine && r.out == numbers(0..lines) && r.err.contains("something is missing"), "{}", r.err);
        assert!(!log.run(&["write", "log", "key"], "x").fine);
        assert_eq!(log.content(), part, "nobody can go on with this");
    }
    // Nothing in the file shows that the last stream is missing, but its end is known elsewhere.
    log.set(&second);
    assert!(log.check().fine);
    let r = log.run(&["check", "log", &log.authority, &three], "");
    assert!(!r.fine && r.err.contains("does not contain that end"), "{}", r.err);
    // Something that is no log stays as it is.
    log.set(b"abc");
    assert!(!log.run(&["write", "log", "key"], "x").fine && log.content() == b"abc");
}

/// Whatever was complete in the file is proven in the end, in the same order and once, wherever the writer was stopped.
#[test]
fn the_writer_is_stopped() {
    let log = Log::new("stopped");
    log.write(&numbers(0..50));
    let (mut state, mut next) = (1, 50);
    for _ in 0..60 {
        let all = log.content();
        let after_first = all.len() - frames(&all)[0].1.len();
        let cut = all.len() - dice(&mut state, after_first.min(6000) + 1);
        let mut expected = Vec::new();
        for (kind, frame) in frames(&all[..cut]) {
            let line = String::from_utf8_lossy(&frame[BEFORE..]).into_owned() + "\n";
            if kind == Type::Data && !expected.contains(&line) {
                expected.push(line);
            }
        }
        log.set(&all[..cut]);
        let new = numbers(next..next + dice(&mut state, 20));
        next += 20;
        log.write(&new);
        let r = log.check();
        assert!(r.fine, "{}", r.err);
        assert_eq!(r.out, expected.concat() + &new);
    }
}

/// If one bit is changed, no other line is shown, and the log is not complete any more. The only exception is a
/// checkpoint that the next one makes up for.
#[test]
fn a_bit_is_changed() {
    let log = Log::new("bits");
    (0..3).for_each(|n| drop(log.write(&numbers(10 * n..10 * n + 10))));
    let (all, mut state) = (log.content(), 1);
    for _ in 0..200 {
        let mut changed = all.clone();
        changed[dice(&mut state, all.len())] ^= 1 << dice(&mut state, 8);
        log.set(&changed);
        let r = log.check();
        assert!(numbers(0..30).starts_with(&r.out) && r.fine == (r.out == numbers(0..30)), "{}", r.err);
    }
}
