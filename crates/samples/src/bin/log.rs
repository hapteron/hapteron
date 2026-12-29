//! A log that anybody can check, and that nobody can change afterwards without being noticed.
//!
//! ```sh
//! log write FILE KEY < LINES        # add lines to a log, or begin one. KEY is a file from `hapteron keygen`
//! log check FILE AUTHORITY [END]    # print the lines that are proven, and say if something is wrong
//! log prove FILE AUTHORITY N        # write the evidence for line N to FILE.N, for `hapteron evidence`
//! ```
//!
//! A stream ends with the program that writes it, so the file has one stream after another. The label of each one names
//! the stream before it, and says how many messages of that one were proven. So nobody can take out a stream, or a part
//! of one that has a successor. Nothing in the file can show that its own end is missing. For this, `write` prints a
//! name for the end. Keep it somewhere else, and `check` says later whether the log still contains it.

use std::{
    collections::VecDeque,
    env,
    error::Error,
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    mem,
    sync::Arc,
};

use hapteron::{Claim, Digest, Expect, Header, Signer, Terms, Type};
use hapteron_engine::{Batcher, Follower, Pool, Publisher, Received, clock, open_key_file};
use hapteron_samples::{place, read_frame};

type Outcome<T = ()> = Result<T, Box<dyn Error>>;

const WINDOW: u32 = 100_000;

/// The name of the end of a stream, which is also the label of the next one.
fn end(stream: &Digest, proven: u64) -> Vec<u8> {
    [&stream[..], &proven.to_be_bytes()].concat()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.as_bytes().chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}

/// A log, as far as it was read.
#[derive(Default)]
struct Log {
    /// How many lines are proven.
    proven: u64,
    /// The lines after them.
    left: VecDeque<Vec<u8>>,
    /// The ends of all streams.
    ends: Vec<Vec<u8>>,
    /// All checkpoints, each with the number of the first line of its stream.
    claims: Vec<(u64, Arc<Claim>)>,
    /// Whether the last stream is complete, and the first thing that was wrong in it.
    complete: bool,
    wrong: Option<String>,
    /// The number of bytes up to the end of the last complete frame.
    length: u64,
}

type Line<'a> = &'a mut dyn FnMut(&[u8]) -> io::Result<()>;

impl Log {
    /// Read a log to its end. `line` gets every line that is proven.
    fn read(file: &File, author: &[u8], line: Line<'_>) -> Outcome<Log> {
        let (mut log, pool) = (Log::default(), Pool::new(1));
        let (mut from, mut frame) = (BufReader::new(file), Vec::new());
        let mut more = read_frame(&mut from, &mut frame)?;
        while more {
            let expect = Expect { window: WINDOW, ..Expect::of(author) };
            let stream = Follower::open(place("log"), pool.clone(), &expect, &frame)?;
            if stream.reader().opening().label != log.ends.last().map_or(&[][..], |end| end) {
                return Err(format!("something is missing or was changed after {} lines", log.proven).into());
            }
            more = log.follow(stream, &mut from, &mut frame, line)?;
        }
        Ok(log)
    }

    /// Read one stream. `true`: another one follows, and `frame` contains its first frame.
    fn follow(
        &mut self,
        mut stream: Follower,
        from: &mut impl Read,
        frame: &mut Vec<u8>,
        line: Line<'_>,
    ) -> Outcome<bool> {
        let (first, mut lines) = (self.proven, VecDeque::<Vec<u8>>::new());
        self.wrong = None;
        loop {
            self.length += frame.len() as u64;
            let next = read_frame(from, frame);
            let more = *next.as_ref().unwrap_or(&false);
            let done = !more || Header::read(frame)?.is_some_and(|head| head.kind == Type::Open);
            // Whatever is wrong, the next checkpoint may prove all lines so far.
            while let Err(e) = if done { stream.wait() } else { stream.poll() } {
                self.wrong.get_or_insert(e.to_string());
            }
            while self.proven < first + stream.reader().proven() {
                line(&lines.pop_front().expect("what is proven was read before"))?;
                self.proven += 1;
            }
            if done {
                let read = (self.proven - first) as usize + lines.len();
                // The stream began with what was left of the last one, unless its writer was stopped before that.
                lines.extend(self.left.drain(..).skip(read));
                self.left = lines;
                self.ends.push(end(stream.reader().stream(), self.proven - first));
                self.complete = stream.reader().ended() && next.is_ok();
                // If the file ends within a frame, only the writer was stopped.
                if let Some(e) = next.err().filter(|e| e.kind() != ErrorKind::UnexpectedEof) {
                    self.wrong.get_or_insert(e.to_string());
                }
                return Ok(more);
            }
            match stream.take(frame) {
                Ok(Received::Unproven { content, .. }) => lines.push_back(content.to_vec()),
                Ok(Received::Checkpoint(claim)) => self.claims.push((first, claim)),
                Ok(_) => {}
                Err(e) => drop(self.wrong.get_or_insert(e.to_string())),
            }
        }
    }
}

fn write(path: &str, key: &str) -> Outcome {
    let (algorithm, private) = open_key_file(key)?;
    let key = hapteron_awslc::signer(algorithm, &private).ok_or("AWS-LC does not have the algorithm of this key")?;
    let mut file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
    file.try_lock().map_err(|_| "another program writes to this log")?;
    let mut log = Log::read(&file, key.authority(), &mut |_| Ok(()))?;
    if let (false, Some(e)) = (log.complete, &log.wrong) {
        return Err(format!("something is wrong after {} lines: {e}", log.proven).into());
    }
    file.set_len(log.length)?; // without a frame that is not complete
    file.seek(SeekFrom::End(0))?;

    let place = place("log");
    let signer = Arc::new(Batcher::new(place.domain.clone(), key, 1000));
    // A log is read long after it was written, so it counts for ever.
    let (label, nonce) = (log.ends.pop().unwrap_or_default(), hapteron_awslc::random());
    let terms = Terms { window: WINDOW, label: &label, since: clock(), ..Terms::until(u64::MAX, nonce) };
    let mut file = BufWriter::new(file);
    let (mut stream, first) = Publisher::open(place, &*signer, signer.clone(), &terms, None)?;
    file.write_all(&first)?;
    let mut failed = Ok(());
    let mut emit = |frame: &[u8]| failed = mem::replace(&mut failed, Ok(())).and(file.write_all(frame));
    // What was not proven when the last writer was stopped comes first.
    for line in log.left.into_iter().map(Ok).chain(io::stdin().lock().split(b'\n')) {
        let line = line?;
        while stream.send(&line, &mut emit).is_err() {
            stream.wait(&mut emit)?; // the signer is behind
        }
    }
    stream.finish(&mut emit)?;
    failed?;
    file.into_inner()?.sync_all()?;
    eprintln!("the end is {}", hex(&end(stream.source().stream(), stream.source().sent())));
    Ok(())
}

fn check(path: &str, author: &str, wanted: Option<&str>) -> Outcome {
    let author = unhex(author).ok_or("this is not an authority")?;
    let mut out = BufWriter::new(io::stdout().lock());
    let log = Log::read(&File::open(path)?, &author, &mut |line| out.write_all(&[line, b"\n"].concat()))?;
    out.flush()?;
    eprintln!("{} lines are proven, and {} more are not", log.proven, log.left.len());
    if !log.complete {
        let why = log.wrong.unwrap_or("the last stream has no end".into());
        return Err(format!("something is wrong after the lines that are proven: {why}").into());
    }
    if wanted.is_some_and(|wanted| !log.ends.iter().any(|end| hex(end) == wanted)) {
        return Err("this log does not contain that end".into());
    }
    eprintln!("the end is {}", log.ends.last().map_or(String::new(), |end| hex(end)));
    Ok(())
}

fn prove(path: &str, author: &str, n: u64) -> Outcome {
    let author = unhex(author).ok_or("this is not an authority")?;
    let (log, place) = (Log::read(&File::open(path)?, &author, &mut |_| Ok(()))?, place("log"));
    // A line can be proven by a later checkpoint although the signature of its own one is wrong. That one is no evidence.
    let covers = |first: u64, c: &Claim| n.checked_sub(first + c.first()).is_some_and(|i| i < c.count() as u64);
    let found = log.claims.iter().find(|(first, c)| covers(*first, c) && c.check(&place.world()).is_ok());
    let (first, claim) = found.ok_or("there is no checkpoint with a valid signature for this line")?;
    Ok(fs::write(format!("{path}.{n}"), claim.evidence(n - first)?)?)
}

fn main() -> Outcome {
    let a: Vec<String> = env::args().skip(1).collect();
    match a.iter().map(|s| &s[..]).collect::<Vec<_>>()[..] {
        ["write", path, key] => write(path, key),
        ["check", path, author] => check(path, author, None),
        ["check", path, author, end] => check(path, author, Some(end)),
        ["prove", path, author, n] => prove(path, author, n.parse()?),
        _ => Err("log write FILE KEY | log check FILE AUTHORITY [END] | log prove FILE AUTHORITY N".into()),
    }
}
