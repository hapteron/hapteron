//! A log that anybody can check, and that nobody can change afterwards without being noticed.
//!
//! ```sh
//! log write FILE < LINES         # makes a key for this log and prints its authority
//! log check FILE AUTHORITY       # print the lines that are proven, and say if something is wrong
//! log prove FILE AUTHORITY N     # write the evidence for line N to FILE.N, for `hapteron evidence`
//! ```

use std::{
    env,
    error::Error,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Write},
    sync::Arc,
};

use hapteron::{Claim, Expect, Reader, Signer, Terms, numbers::ML_DSA_65};
use hapteron_engine::{Batcher, Follower, Pool, Publisher, Received, clock};
use hapteron_samples::{new_key, place, read_frame};

const WINDOW: u32 = 100_000;

fn write(path: &str) -> Result<(), Box<dyn Error>> {
    let place = place("log");
    let signer = Arc::new(Batcher::new(place.domain.clone(), new_key(ML_DSA_65), 1000));
    println!("{}", Signer::authority(&*signer).iter().map(|b| format!("{b:02x}")).collect::<String>());
    // A log is read long after it was written, so it counts for ever.
    let terms = Terms { window: WINDOW, since: clock(), ..Terms::until(u64::MAX, hapteron_awslc::random()) };
    let mut file = BufWriter::new(File::create_new(path)?);
    let (mut log, first) = Publisher::open(&place.domain, &*signer, signer.clone(), &terms, None)?;
    file.write_all(&first)?;
    let mut failed = Ok(());
    let mut emit = |frame: &[u8]| failed = std::mem::replace(&mut failed, Ok(())).and(file.write_all(frame));
    for line in io::stdin().lines() {
        let line = line?;
        while log.send(line.as_bytes(), &mut emit).is_err() {
            log.wait(&mut emit)?; // the signer is behind
        }
    }
    log.finish(&mut emit)?;
    failed?;
    Ok(file.into_inner()?.sync_all()?)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    s.as_bytes().chunks(2).map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()).collect()
}

type Log = (Reader, Vec<Arc<Claim>>);

/// Read the whole log. `line` hears about every line, but only those below [`Reader::proven`] are proven.
fn read(path: &str, author: &str, mut line: impl FnMut(&[u8])) -> Result<Log, Box<dyn Error>> {
    let author = unhex(author).ok_or("this is not an authority")?;
    let (mut file, mut frame) = (BufReader::new(File::open(path)?), Vec::new());
    read_frame(&mut file, &mut frame)?;
    let expect = Expect { window: WINDOW, ..Expect::of(&author) };
    let mut log = Follower::open(place("log"), Pool::new(1), &expect, &frame)?;
    let mut claims = Vec::new();
    while read_frame(&mut file, &mut frame).unwrap_or(false) {
        match log.take(&mut frame) {
            Ok(Received::Unproven { content, .. }) => line(content),
            Ok(Received::Checkpoint(claim)) => claims.push(claim),
            Ok(_) => {}
            Err(e) => {
                eprintln!("something is wrong after the last checkpoint: {e}");
                break;
            }
        }
        log.poll()?;
    }
    log.wait()?;
    Ok((log.into_reader(), claims))
}

fn main() -> Result<(), Box<dyn Error>> {
    let a: Vec<String> = env::args().skip(1).collect();
    match &a.iter().map(|s| &s[..]).collect::<Vec<_>>()[..] {
        ["write", path] => write(path),
        ["check", path, author] => {
            let (mut text, mut ends) = (Vec::new(), Vec::new());
            let (log, _) = read(path, author, |content| {
                text.extend_from_slice(content);
                text.push(b'\n');
                ends.push(text.len());
            })?;
            let proven = log.proven() as usize;
            io::stdout().write_all(&text[..proven.checked_sub(1).map_or(0, |i| ends[i])])?;
            let end = if log.ended() { "is complete" } else { "has no end" };
            eprintln!("{proven} of {} lines are proven, and the log {end}", ends.len());
            if log.ended() { Ok(()) } else { Err("this log is damaged or not complete".into()) }
        }
        ["prove", path, author, n] => {
            let n: u64 = n.parse()?;
            let (log, claims) = read(path, author, |_| ())?;
            if n >= log.proven() {
                return Err("this line is not proven".into());
            }
            let claim = claims.iter().rfind(|c| c.first() <= n).ok_or("there is no checkpoint")?;
            Ok(fs::write(format!("{path}.{n}"), claim.evidence(n)?)?)
        }
        _ => Err("log write FILE | log check FILE AUTHORITY | log prove FILE AUTHORITY N".into()),
    }
}
