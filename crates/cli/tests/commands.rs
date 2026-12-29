//! The two programs, as somebody would use them in a shell.

use std::{
    env, fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use hapteron::{Kind, Nothing, Signer, Source, Terms, World, numbers::ED25519};
use hapteron_cli::{domain, hex, make_key, modules, read_key, signer};
use hapteron_engine::{Remote, clock};

/// A directory of its own for each test.
struct Shell(PathBuf);

impl Shell {
    fn new(name: &str) -> Self {
        let dir = env::temp_dir().join(format!("hapteron-commands-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Shell(dir)
    }

    fn command(&self, line: &str) -> Command {
        let mut words = line.split(' ');
        let program = match words.next() {
            Some("hapterond") => env!("CARGO_BIN_EXE_hapterond"),
            _ => env!("CARGO_BIN_EXE_hapteron"),
        };
        let mut command = Command::new(program);
        command.args(words).current_dir(&self.0).stdin(Stdio::null());
        command
    }

    /// What a command prints. It has to succeed.
    fn run(&self, line: &str) -> String {
        let out = self.command(line).output().unwrap();
        assert!(out.status.success(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(out.stderr.is_empty(), "{line}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }

    /// What a command says when it fails.
    fn fail(&self, line: &str) -> String {
        let out = self.command(line).output().unwrap();
        assert!(!out.status.success() && out.stdout.is_empty(), "{line}: {}", String::from_utf8_lossy(&out.stdout));
        String::from_utf8(out.stderr).unwrap()
    }

    fn write(&self, name: &str, content: impl AsRef<[u8]>) {
        fs::write(self.0.join(name), content).unwrap();
    }

    fn read(&self, name: &str) -> Vec<u8> {
        fs::read(self.0.join(name)).unwrap()
    }

    /// Make a key, and a file with its authority. The result is the id of the authority.
    fn key(&self, name: &str, algorithm: &str) -> String {
        let authority = self.run(&format!("hapteron keygen {algorithm} {name}.key"));
        self.write(&format!("{name}.authority"), &authority);
        let shown = self.run(&format!("hapteron show {name}.authority"));
        shown.lines().find_map(|l| l.strip_prefix("id ")).unwrap().to_owned()
    }

    /// Start a server, and wait until it is there.
    fn serve(&self, line: &str) -> Stopped {
        let mut child = self.command(line).stdout(Stdio::null()).spawn().unwrap();
        let start = Instant::now();
        while Remote::keys(self.0.join("sock")).is_err() {
            assert!(child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(20), "{line}");
            thread::sleep(Duration::from_millis(5));
        }
        Stopped(child)
    }
}

/// A server that is stopped at the end of a test.
struct Stopped(Child);

impl Drop for Stopped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn files_are_signed() {
    let sh = Shell::new("files");
    let id = sh.key("my", "ml-dsa-65");
    // Files are read in pieces of 65,536 bytes.
    for length in [0, 5, 65_535, 65_536, 65_537, 200_000] {
        let content: Vec<u8> = (0..length).map(|i: usize| (i % 251) as u8).collect();
        sh.write("message", &content);
        sh.run("hapteron sign example my.key message proof");
        let said = sh.run("hapteron verify example my.authority message proof");
        assert_eq!(said, format!("valid\nsigned by the ml-dsa-65 key with the id {id}\n"));
        let (d, m) = (domain("example"), modules());
        let w = World { modules: &m, domain: &d, now: 0, memory: &Nothing };
        let authority = read_key(sh.0.join("my.key").to_str().unwrap()).unwrap().1.authority().to_vec();
        assert_eq!(w.verify(&authority, &d.statement(Kind::Message, &content).digest, &sh.read("proof")), Ok(()));
        let text = hex(&authority);
        assert!(sh.run(&format!("hapteron verify example {text} message proof")).starts_with("valid"));
        assert_eq!(sh.run("hapteron authority my.key"), text + "\n");
    }
    let mut child = sh.command("hapteron sign example my.key - proof").stdin(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"from a pipe").unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(sh.fail("hapteron verify example my.authority message proof"), "proof: invalid signature\n");
    sh.write("message", "from a pipe");
    sh.run("hapteron verify example my.authority message proof");
    assert_eq!(sh.fail("hapteron verify other my.authority message proof"), "proof: invalid signature\n");
}

/// Every error says which file it is about.
#[test]
fn errors_name_the_file() {
    let sh = Shell::new("errors");
    sh.key("my", "ed25519");
    sh.write("message", "x");
    sh.run("hapteron sign example my.key message proof");
    for (line, name) in [
        ("hapteron sign example missing message proof", "missing: No such file"),
        ("hapteron sign example my.key missing proof", "missing: No such file"),
        ("hapteron sign example my.key message no/where", "no/where: No such file"),
        ("hapteron sign example message message proof", "message: others can read this private key"),
        ("hapteron sign example my.key message proof --grant missing", "missing: No such file"),
        ("hapteron sign example my.key message proof --grant message", "message: malformed bytes"),
        ("hapteron sign example my.key message proof --store missing", "missing: No such file"),
        ("hapteron verify example missing message proof", "missing: there is no such file, and it is not an authority"),
        ("hapteron verify example my.key message proof", "my.key: this is not an authority"),
        ("hapteron verify example my.authority missing proof", "missing: No such file"),
        ("hapteron verify example my.authority message missing", "missing: No such file"),
        ("hapteron verify example my.authority message message", "message: malformed bytes"),
        ("hapteron verify example my.authority message proof --store missing", "missing: No such file"),
        ("hapteron verify example my.authority message proof --store message", "message: line 1 cannot be read"),
        ("hapteron grant example my.key my.authority 1h grant --store message", "message: line 1 cannot be read"),
        ("hapteron evidence example my.authority message missing", "missing: No such file"),
        ("hapteron evidence example my.authority missing proof", "missing: No such file"),
        ("hapteron evidence example my.authority message proof", "proof: malformed bytes"),
        ("hapteron grant example my.key my.authority 1h no/where", "no/where: No such file"),
        ("hapteron grant example my.key my.authority tomorrow grant", "tomorrow: this is not a time"),
        ("hapteron grant example my.key my.authority 1000 grant", "1000: this is not a time that is still to come"),
        ("hapteron grant example my.key missing 1h grant", "missing: there is no such file"),
        ("hapteron revoke example my.key missing revocation", "missing: No such file"),
        ("hapteron revoke example my.key message revocation", "message: "),
        ("hapteron revoke example my.key all revocation --store no/where", "no/where: No such file"),
        ("hapteron show missing", "missing: No such file"),
        ("hapteron keygen ed25519 my.key", "my.key: File exists"),
        ("hapteron keygen rsa new.key", "there is no algorithm rsa"),
        ("hapteron keys sock", "sock: No such file"),
        ("hapteron stat message", "message: "),
        ("hapteron sign example sock#my message proof", "sock: No such file"),
        ("hapterond example sock my=missing", "missing: No such file"),
        ("hapterond example sock my=my.key:rsa", "my=my.key:rsa: there is no kind rsa"),
        ("hapterond example message my=my.key", "message: this exists and is not a socket"),
    ] {
        let said = sh.fail(line);
        assert!(said.starts_with(name) && said.lines().count() == 1, "{line}: {said}");
    }
    assert_eq!(sh.read("message"), b"x");
    // Options that do not fit, and too many or too few words, are answered with the manual.
    for line in [
        "hapteron",
        "hapteron sign example my.key message",
        "hapteron verify example my.authority message proof --grant proof",
        "hapteron keygen ed25519 x.key --store store",
        "hapteron record example store",
        "hapterond example sock",
        "hapterond --connections 5",
    ] {
        assert!(sh.fail(line).contains("DOMAIN SOCKET NAME=KEYFILE") || sh.fail(line).contains("hapteron keygen"));
    }
    assert!(sh.fail("hapteron verify example my.authority message proof --store").contains("--store needs a file"));
}

#[test]
fn grants_and_revocations() {
    let sh = Shell::new("grants");
    let (_, worker) = (sh.key("root", "ml-dsa-44"), sh.key("worker", "ed25519"));
    sh.key("other", "ed25519");
    sh.write("message", "x");
    let sign = "hapteron sign example worker.key message proof --grant grant";
    let verify = "hapteron verify example root.authority message proof";
    let (sign_here, verify_here) = (format!("{sign} --store store"), format!("{verify} --store store"));

    sh.run("hapteron grant example root.key worker.authority 90m grant");
    sh.run(sign);
    let said = sh.run(verify);
    assert!(said.starts_with(&format!("valid\nsigned by the ed25519 key with the id {worker}\nwith a grant until 2")));
    let shown = sh.run("hapteron show grant");
    assert!(shown.starts_with("a grant, ") && shown.contains(&worker) && shown.contains("\nepoch 0, "), "{shown}");
    let wrong = sh.fail("hapteron sign example other.key message proof --grant grant");
    assert_eq!(wrong, "grant: this grant is for another key\n");
    assert_eq!(sh.fail(&sign.replace("example", "elsewhere")), "grant: invalid signature\n");
    assert!(sh.fail("hapteron revoke example other.key grant revocation").starts_with("grant: "));

    // Whoever has recorded the revocation refuses the proof. The others cannot know.
    sh.run("hapteron record example store grant");
    sh.run(&verify_here);
    sh.run("hapteron revoke example root.key grant revocation");
    sh.run(&verify_here);
    sh.run("hapteron record example store revocation revocation");
    assert_eq!(sh.fail(&verify_here), "proof: revoked\n");
    assert_eq!(sh.fail(&sign_here), "grant: revoked\n");
    assert_eq!(sh.fail("hapteron record example store grant"), "grant: revoked\n");
    sh.run(verify);
    assert!(sh.run("hapteron show revocation").contains("\nends the grant to the authority with the id "));

    // Everything ends. The store of the root key says which epoch comes next.
    sh.run("hapteron grant example root.key worker.authority 1h grant --store root.store");
    sh.run("hapteron revoke example root.key all everything --store root.store");
    assert!(sh.run("hapteron show everything").contains("\nends all grants and streams of epoch 0 and before\n"));
    assert_eq!(
        sh.fail(&format!("{sign} --store root.store")),
        "grant: the author has ended all grants and streams of this epoch\n"
    );
    sh.run("hapteron grant example root.key worker.authority 1h newer --store root.store");
    assert!(sh.run("hapteron show newer").contains("\nepoch 1, "));
    sh.run(&sign.replace("grant", "newer").replace("--newer", "--grant"));
    // All that is missing here is the revocation, and the order of the files does not matter.
    assert!(sh.fail("hapteron record example store newer").contains("newer: the author has ended an epoch"));
    let said = sh.fail("hapteron record example store newer missing grant message everything");
    let mut said: Vec<_> = said.lines().map(|l| l.split(": ").next().unwrap()).collect();
    said.sort();
    assert_eq!(said, ["grant", "message", "missing"], "the others are recorded");
    assert!(sh.run(&verify_here).starts_with("valid\n"));
    let store = String::from_utf8(sh.read("store")).unwrap();
    let count = |kind| store.lines().filter(|l| l.starts_with(kind)).count();
    assert_eq!((count("recorded "), count("revoked "), count("epoch ")), (1, 1, 1));
}

#[test]
fn a_stream_is_shown_and_ended() {
    let sh = Shell::new("streams");
    sh.key("my", "ed25519");
    let (d, m) = (domain("example"), modules());
    let w = World { modules: &m, domain: &d, now: clock(), memory: &Nothing };
    let key = read_key(sh.0.join("my.key").to_str().unwrap()).unwrap().1;
    let terms = Terms::until(clock() + 100, hapteron_rustcrypto::random());
    let (mut source, mut file) = Source::open(&w, &key, &terms, None).unwrap();
    let mut frame = vec![0; 1 + source.overhead()];
    source.data(b"x", &mut frame).unwrap();
    file.extend(&frame);
    let batch = source.cut(true).unwrap();
    let proof = key.prove(&batch.statement()).unwrap();
    file.extend(source.checkpoint(&w, &batch, &proof).unwrap());
    sh.write("stream", &file);
    sh.write("evidence", batch.evidence(0, &proof).unwrap());
    sh.write("message", "x");
    let shown = sh.run("hapteron show stream");
    for part in ["a stream is opened, ", "message 0 of stream ", "for 1 messages from 0"] {
        assert!(shown.contains(part), "{shown}");
    }
    sh.write("cut", &file[..file.len() - 1]);
    assert!(sh.run("hapteron show cut").ends_with(" more bytes, which are not a frame\n"));
    assert!(sh.run("hapteron show evidence").starts_with("evidence, "));

    let evidence = "hapteron evidence example my.authority message evidence";
    assert_eq!(sh.run(evidence), format!("valid: message 0 of stream {}\n", source.stream()));
    sh.run("hapteron revoke example my.key stream revocation --store store");
    assert_eq!(sh.fail(&format!("{evidence} --store store")), "evidence: revoked\n");
    assert!(sh.run("hapteron show revocation").contains("\nends a stream\n"));
}

#[test]
fn a_key_in_hapterond() {
    let sh = Shell::new("server");
    let id = sh.key("my", "ml-dsa-65");
    sh.key("other", "p-256");
    sh.write("message", "x");
    // A server that was killed leaves its socket behind.
    for _ in 0..2 {
        let server =
            sh.serve("hapterond --connections 7 example sock all=my.key:message,grant,revoke some=my.key:open");
        assert_eq!(sh.run("hapteron keys sock").lines().count(), 2);
        sh.run("hapteron sign example sock#all message proof");
        assert!(sh.run("hapteron verify example my.authority message proof").contains(&id));
        let counters = sh.run("hapteron stat sock");
        assert!(
            counters.contains("1  signatures with all") && counters.contains("7  connections, at most"),
            "{counters}"
        );
        drop(server);
    }
    let _server = sh.serve("hapterond example sock all=my.key:message,grant,revoke some=my.key:open other=other.key");
    assert_eq!(sh.fail("hapteron sign example sock#some message proof"), "sock#some: outside a restriction\n");
    assert_eq!(sh.fail("hapteron sign other sock#all message proof"), "sock#all: the signer works for another place\n");
    assert_eq!(sh.fail("hapteron sign example sock#none message proof"), "sock has no key none\n");
    sh.run("hapteron grant example sock#all other.authority 1h grant");
    sh.run("hapteron sign example sock#other message proof --grant grant");
    assert!(sh.run("hapteron verify example my.authority message proof").contains("the p-256 key"));
    sh.run("hapteron revoke example sock#all grant revocation");
    assert_eq!(sh.fail("hapteron revoke example sock#all all x"), "sock#all: outside a restriction\n");
    sh.write("long", vec![0; 17 << 20]);
    let said = sh.fail("hapteron sign example sock#all long proof");
    assert!(said.starts_with("long: ") && said.contains("too long"), "{said}");
    let said = sh.fail("hapterond example sock all=my.key");
    assert_eq!(said, "sock: another server answers here\n");
}

#[test]
fn keys_are_private() {
    let sh = Shell::new("private");
    let path = sh.0.join("a.key");
    make_key("ed25519", path.to_str().unwrap()).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
    let text = fs::read_to_string(&path).unwrap();
    let (name, private) = text.lines().last().unwrap().split_once(' ').unwrap();
    assert_eq!(name, "ed25519");
    let private: Vec<u8> = hapteron_cli::unhex(private).unwrap();
    let authority = signer(ED25519, &private).unwrap().authority().to_vec();
    assert_eq!(authority, read_key(path.to_str().unwrap()).unwrap().1.authority());
}
