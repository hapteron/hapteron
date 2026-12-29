use std::{
    fmt,
    io::{self, BufReader, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError, mpsc},
    thread,
};

use hapteron::{Cut, Refusal, Signer, Statement};

use crate::{
    Promise, SignLater, Ticket,
    process::PerProcess,
    promise,
    server::{ALONE, COUNTERS, KEYS, LIMIT, SIGN, read_frame, write_frame},
};

/// One connection. The answers come in the order of the requests.
struct Line {
    to: UnixStream,
    asked: mpsc::Sender<Promise<Vec<u8>>>,
}

impl Line {
    /// Connect, and ask first of all for the keys. The server may have been started again with another key under this name.
    fn new(path: &Path, name: &str, authority: &[u8]) -> io::Result<Self> {
        let mut to = UnixStream::connect(path)?;
        write_frame(&mut to, KEYS, &[])?;
        let mut from = BufReader::new(to.try_clone()?);
        let (asked, waiting) = mpsc::channel::<Promise<Vec<u8>>>();
        let (name, authority) = (name.to_owned(), authority.to_vec());
        thread::Builder::new().name("hapteron-remote".into()).spawn(move || {
            // When the connection ends, so does this thread, and whoever still waits hears that the server is gone.
            let Ok(Some((status, keys))) = read_frame(&mut from) else { return };
            if let Err(e) = result(status, keys).and_then(|keys| same(&keys, &name, &authority)) {
                let _ = from.get_ref().shutdown(Shutdown::Both);
                return waiting.iter().for_each(|p| p.set(Err(e)));
            }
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
        let _ = self.to.shutdown(Shutdown::Both);
    }
}

fn result(status: u8, body: Vec<u8>) -> Result<Vec<u8>, Refusal> {
    match (status, &body[..]) {
        (0, _) => Ok(body),
        (_, [a, b]) => Err(Refusal::new(u16::from_be_bytes([*a, *b])).unwrap_or(Refusal::NotSigned)),
        _ => Err(Refusal::Malformed),
    }
}

/// The names and authorities in an answer to [`KEYS`].
fn keys(body: &[u8]) -> Result<Vec<(String, Vec<u8>)>, Refusal> {
    let (mut b, mut keys) = (Cut::new(body), Vec::new());
    while b.end().is_err() {
        let n = b.number(1)? as usize;
        keys.push((String::from_utf8_lossy(b.take(n)?).into_owned(), b.sized()?.to_vec()));
    }
    Ok(keys)
}

fn same(body: &[u8], name: &str, authority: &[u8]) -> Result<(), Refusal> {
    match keys(body)?.into_iter().find(|(n, _)| n == name) {
        None => Err(Refusal::UnknownAuthority),
        Some((_, a)) if a != authority => Err(Refusal::OtherKey),
        Some(_) => Ok(()),
    }
}

/// Ask something that the server can answer at once.
fn ask(path: &Path, op: u8) -> io::Result<Vec<u8>> {
    let error = |kind, why: &dyn fmt::Display| io::Error::new(kind, format!("{}: {why}", path.display()));
    let mut stream = UnixStream::connect(path).map_err(|e| error(e.kind(), &e))?;
    let mut answer = || {
        stream.set_read_timeout(Some(LIMIT))?;
        write_frame(&mut stream, op, &[])?;
        read_frame(&mut stream)
    };
    match answer() {
        Ok(Some((status, body))) => result(status, body).map_err(|e| error(io::ErrorKind::Other, &e)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(error(io::ErrorKind::TimedOut, &"there is no answer")),
        // It has too many connections, or it is from another version.
        _ => Err(error(io::ErrorKind::UnexpectedEof, &"the server closed the connection")),
    }
}

/// A key that a [`Server`](crate::Server) keeps.
///
/// If the server was started again, the next request connects again. If it has another key under this name then, the
/// result is [`Refusal::OtherKey`], and [`Refusal::UnknownAuthority`] if it has none, until the old key is back.
pub struct Remote {
    path: PathBuf,
    name: String,
    authority: Vec<u8>,
    flags: u8,
    line: PerProcess<Mutex<Option<Line>>>,
}

impl Remote {
    /// Use the key with this name.
    pub fn new(path: impl Into<PathBuf>, name: &str) -> io::Result<Self> {
        let path = path.into();
        let none = || io::Error::new(io::ErrorKind::NotFound, format!("{} has no key {name}", path.display()));
        let (_, authority) = Self::keys(&path)?.into_iter().find(|(n, _)| n == name).ok_or_else(none)?;
        Ok(Remote { path, name: name.to_owned(), authority, flags: 0, line: PerProcess::default() })
    }

    /// Let every proof be a signature of its own and not a list, for verifiers that do not read lists.
    #[must_use]
    pub fn alone(self) -> Self {
        Remote { flags: ALONE, ..self }
    }

    /// The names and authorities of all keys that the server keeps.
    pub fn keys(path: impl AsRef<Path>) -> io::Result<Vec<(String, Vec<u8>)>> {
        keys(&ask(path.as_ref(), KEYS)?).map_err(io::Error::other)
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

    fn submit(&self, s: &Statement<'_>) -> Ticket<Vec<u8>> {
        let mut request = Vec::with_capacity(s.content.len() + 400);
        let head = [&[self.name.len() as u8], self.name.as_bytes(), &[self.flags, s.kind as u8, s.digest.len() as u8]];
        if write_frame(&mut request, SIGN, &[&head.concat(), &s.digest, s.content]).is_err() {
            return Ticket::ready(Err(Refusal::TooLong));
        }
        let mut line = self.line.get().lock().unwrap_or_else(PoisonError::into_inner);
        // A connection that broke shows it when it is used. Then try once more with a new one.
        for _ in 0..2 {
            if line.is_none() {
                *line = Line::new(&self.path, &self.name, &self.authority).ok();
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
        self.submit(statement).wait()
    }
}
