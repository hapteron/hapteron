use std::{
    io::{self, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError, mpsc},
    thread,
};

use hapteron::{Cut, Kind, Refusal, Signer, Statement};

use crate::{
    Promise, SignLater, Ticket, promise,
    server::{COUNTERS, KEYS, SIGN, read_frame, write_frame},
};

struct Line {
    to: UnixStream,
    asked: mpsc::Sender<Promise<Vec<u8>>>,
}

impl Line {
    fn new(path: &Path) -> io::Result<Self> {
        let to = UnixStream::connect(path)?;
        let from = to.try_clone()?;
        let (asked, waiting) = mpsc::channel::<Promise<Vec<u8>>>();
        thread::Builder::new().name("hapteron-remote".into()).spawn(move || {
            let mut from = BufReader::new(from);
            // When the connection ends, so does this thread, and whoever still waits hears that the server is gone.
            while let Ok(Some((status, body))) = read_frame(&mut from) {
                let Ok(p) = waiting.recv() else { return };
                p.set(result(status, body));
            }
        })?;
        Ok(Line { to, asked })
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        let _ = self.to.shutdown(std::net::Shutdown::Both);
    }
}

fn result(status: u8, body: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    match (status, &body[..]) {
        (0, _) => Ok(body),
        (_, [a, b]) => Err(Refusal::new(u16::from_be_bytes([*a, *b])).unwrap_or(Refusal::NotSigned)),
        _ => Err(Refusal::Malformed),
    }
}

/// A key that a [`Server`](crate::Server) keeps. If the server was started again, the next request connects again.
pub struct Remote {
    path: PathBuf,
    name: String,
    authority: Vec<u8>,
    line: Mutex<Option<Line>>,
}

fn ask(path: &Path, op: u8) -> io::Result<Vec<u8>> {
    let mut stream = UnixStream::connect(path)?;
    write_frame(&mut stream, op, &[])?;
    let (status, body) = read_frame(&mut stream)?.ok_or(io::ErrorKind::UnexpectedEof)?;
    result(status, body).map_err(io::Error::other)
}

impl Remote {
    /// Use the key with this name.
    pub fn new(path: impl Into<PathBuf>, name: &str) -> io::Result<Self> {
        let path = path.into();
        let keys = Self::keys(&path)?;
        let (_, authority) = keys.into_iter().find(|(n, _)| n == name).ok_or(io::ErrorKind::NotFound)?;
        let line = Mutex::new(Some(Line::new(&path)?));
        Ok(Remote { path, name: name.to_owned(), authority, line })
    }

    /// The names and authorities of all keys that the server keeps.
    pub fn keys(path: impl AsRef<Path>) -> io::Result<Vec<(String, Vec<u8>)>> {
        let body = ask(path.as_ref(), KEYS)?;
        let mut b = Cut::new(&body);
        let mut keys = Vec::new();
        while b.end().is_err() {
            let mut next = || -> Result<_, Refusal> {
                let n = b.number(1)? as usize;
                Ok((String::from_utf8_lossy(b.take(n)?).into_owned(), b.sized()?.to_vec()))
            };
            keys.push(next().map_err(io::Error::other)?);
        }
        Ok(keys)
    }

    /// The counters of the server, one line each.
    pub fn counters(path: impl AsRef<Path>) -> io::Result<String> {
        ask(path.as_ref(), COUNTERS).map(|b| String::from_utf8_lossy(&b).into_owned())
    }
}

impl SignLater for Remote {
    fn authority(&self) -> &[u8] {
        &self.authority
    }

    fn submit(&self, kind: Kind, content: Vec<u8>) -> Ticket<Vec<u8>> {
        let mut request = Vec::with_capacity(content.len() + 300);
        let head = [&[self.name.len() as u8], self.name.as_bytes(), &[kind as u8]].concat();
        if write_frame(&mut request, SIGN, &[&head, &content]).is_err() {
            return Ticket::ready(Err(Refusal::TooLong));
        }
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        // A connection that broke shows it when it is used. Then try once more with a new one.
        for _ in 0..2 {
            if line.is_none() {
                *line = Line::new(&self.path).ok();
            }
            let Some(l) = &mut *line else { break };
            let (p, ticket) = promise();
            if l.asked.send(p).is_ok() && l.to.write_all(&request).is_ok() {
                return ticket;
            }
            *line = None;
        }
        Ticket::ready(Err(Refusal::Gone))
    }
}

impl Signer for Remote {
    fn authority(&self) -> &[u8] {
        &self.authority
    }

    fn prove(&self, statement: &Statement<'_>) -> Result<Vec<u8>, Refusal> {
        self.submit(statement.kind, statement.content.to_vec()).wait()
    }
}
