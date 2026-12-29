use std::{
    fs,
    io::{self, BufRead, BufReader, BufWriter, Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

use hapteron::{Cut, Digest, Domain, Kind, Refusal, Signer, Statement};

use crate::{Batcher, Counter, Counters, SignLater, Ticket};

pub(crate) const VERSION: u8 = 2;
pub(crate) const SIGN: u8 = 1;
pub(crate) const KEYS: u8 = 2;
pub(crate) const COUNTERS: u8 = 3;

/// Flag of [`SIGN`]: a signature of its own, never a list.
pub(crate) const ALONE: u8 = 1;

/// The longest request or answer.
const MOST: usize = (1 << 24) + 1024;

/// How many answers a client may owe to read before it has to wait.
const AHEAD: usize = 4096;

/// How long the other side may take for a request, or to make room for an answer.
pub(crate) const LIMIT: Duration = Duration::from_secs(10);

/// How many files the program can open besides those of the connections.
const SPARE: usize = 16;

/// A key that a [`Server`] keeps, and what may be signed with it.
pub struct Served {
    /// What clients call it: 1 to 255 bytes.
    pub name: String,
    /// What signs.
    pub signer: Box<dyn Signer>,
    /// The kinds of statements that clients may ask for. Leave out [`Kind::Grant`] and the revocations unless a client
    /// needs them. Never add [`Kind::List`]: whoever may sign lists may sign anything.
    pub kinds: Vec<Kind>,
    /// How many signatures are made at the same time, at least 1: see [`Batcher::with_threads`].
    pub threads: usize,
}

struct Shelf {
    name: String,
    batcher: Batcher,
    kinds: Vec<Kind>,
}

/// What the threads of all connections share.
struct Shared {
    keys: Vec<Shelf>,
    counters: Counters,
    statements: Counter,
}

/// Keeps private keys in a process of its own and signs for others.
///
/// Clients send the kind and the content of a statement, never only a digest, so the server knows what it signs. It decides
/// about the domain and the kinds. Statements from all clients share signatures, as with any [`Batcher`].
pub struct Server {
    shared: Arc<Shared>,
    connections: usize,
    limit: Duration,
}

pub(crate) fn read_frame(from: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0; 6];
    match from.read_exact(&mut head[..1]) {
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None), // nothing follows
        first => first?,
    }
    from.read_exact(&mut head[1..])?;
    let n = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
    if head[4] != VERSION || !(6..=MOST).contains(&n) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = vec![0; n - 6];
    from.read_exact(&mut body)?;
    Ok(Some((head[5], body)))
}

pub(crate) fn write_frame(to: &mut impl Write, op: u8, parts: &[&[u8]]) -> io::Result<()> {
    let n = 6 + parts.iter().map(|p| p.len()).sum::<usize>();
    if n > MOST {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    to.write_all(&(n as u32).to_be_bytes())?;
    to.write_all(&[VERSION, op])?;
    parts.iter().try_for_each(|p| to.write_all(p))
}

impl Server {
    /// At most `most` statements may wait for each key.
    pub fn new(domain: &Domain, keys: Vec<Served>, most: usize, counters: Counters) -> Self {
        let shelf = |k: Served| {
            let batcher = Batcher::new(domain.clone(), k.signer, most).with_threads(k.threads.max(1));
            Shelf { batcher, name: k.name, kinds: k.kinds }
        };
        let (keys, statements) = (keys.into_iter().map(shelf).collect(), counters.counter("statements"));
        Server { shared: Arc::new(Shared { keys, counters, statements }), connections: 1000, limit: LIMIT }
    }

    /// Have at most so many connections at the same time. One more is closed at once. The default is 1,000, and there are
    /// fewer if the program cannot open so many files.
    #[must_use]
    pub fn with_connections(self, connections: usize) -> Self {
        Server { connections, ..self }
    }

    /// Close a connection if a request that has begun is not complete after this time, or if the client reads none of its
    /// answers for so long. The default is ten seconds. Between two requests, a client can wait as long as it likes.
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Server { limit, ..self }
    }

    /// Listen on a socket that only the same user can open.
    ///
    /// If a server that is gone has left its socket there, the new one takes its place. Anything else stays, and is an
    /// error.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<UnixListener> {
        let path = path.as_ref();
        make_way(path)
            .and_then(|()| listen(path))
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))
    }

    /// Serve everybody who connects, for ever.
    pub fn serve(&self, listener: &UnixListener) -> ! {
        let count = |name: &str| self.shared.counters.counter(name);
        let (accepted, broken) = (count("connections"), count("connections, broken"));
        let (refused, failed) = (count("connections, too many"), count("connections, failed"));
        let most = room(listener, self.connections);
        count("connections, at most").most(most as u64);
        let open = Arc::new(()); // every connection has a copy
        loop {
            // The usual reason for an error is that too many files are open. It is gone when some of them are closed.
            let Ok((stream, _)) = listener.accept() else {
                failed.add(1);
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            if Arc::strong_count(&open) > most {
                refused.add(1);
                continue;
            }
            let (shared, limit, broken, one) = (self.shared.clone(), self.limit, broken.clone(), open.clone());
            let run = move || {
                if shared.serve(&stream, limit).is_err() {
                    broken.add(1);
                }
                drop((stream, one));
            };
            let started = thread::Builder::new().name("hapteron-client".into()).spawn(run).is_ok();
            if started { &accepted } else { &failed }.add(1);
        }
    }
}

/// Take away what a server left behind. The path may also be a mistake, and name a file that is needed.
fn make_way(path: &Path) -> io::Result<()> {
    let about = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        about => about?,
    };
    if !about.file_type().is_socket() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "this exists and is not a socket"));
    }
    match UnixStream::connect(path) {
        Ok(_) => Err(io::Error::new(io::ErrorKind::AddrInUse, "another server answers here")),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path),
        Err(e) => Err(e),
    }
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    // Nobody else can reach the socket before its permissions are set, because the directory is private.
    let mut name = path.file_name().ok_or(io::ErrorKind::InvalidInput)?.to_owned();
    name.push(format!(".{}", std::process::id()));
    let private: PathBuf = path.with_file_name(name);
    fs::DirBuilder::new().mode(0o700).create(&private)?;
    let bound = UnixListener::bind(private.join("s")).and_then(|listener| {
        fs::set_permissions(private.join("s"), fs::Permissions::from_mode(0o600))?;
        fs::rename(private.join("s"), path)?;
        Ok(listener)
    });
    let _ = fs::remove_file(private.join("s"));
    fs::remove_dir(&private)?;
    bound
}

/// How many of `most` connections there is room for. Each of them is an open file, and only trying shows how many the
/// program can still open.
fn room(listener: &UnixListener, most: usize) -> usize {
    let free: Vec<_> = (0..most + SPARE).map_while(|_| listener.try_clone().ok()).collect();
    free.len().saturating_sub(SPARE).max(1)
}

/// Reads from a client until a certain time.
struct Timed<'a> {
    stream: &'a UnixStream,
    until: Option<Instant>,
    /// Whether the stream has a limit now.
    limited: bool,
}

impl Read for Timed<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            let left = self.until.map(|t| t.saturating_duration_since(Instant::now()));
            if left == Some(Duration::ZERO) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if left.is_some() || self.limited {
                // On macOS, this fails if the client has gone. Then reading does not wait either.
                let _ = self.stream.set_read_timeout(left);
                self.limited = left.is_some();
            }
            match self.stream.read(out) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                result => return result,
            }
        }
    }
}

impl Shared {
    /// Read requests as fast as they come, and answer them in the same order.
    fn serve(&self, stream: &UnixStream, limit: Duration) -> io::Result<()> {
        let _ = stream.set_write_timeout(Some(limit)); // the same as above
        let mut from = BufReader::new(Timed { stream, until: None, limited: false });
        let mut next = move || -> io::Result<Option<(u8, Vec<u8>)>> {
            from.get_mut().until = None;
            if from.fill_buf()?.is_empty() {
                return Ok(None);
            }
            from.get_mut().until = Some(Instant::now() + limit);
            read_frame(&mut from)
        };
        let (send, receive) = mpsc::sync_channel::<Ticket<Vec<u8>>>(AHEAD);
        thread::scope(|s| {
            let answers = thread::Builder::new().name("hapteron-answers".into()).spawn_scoped(s, move || {
                let result = self.write_answers(stream, &receive);
                if result.is_err() {
                    let _ = stream.shutdown(Shutdown::Both); // so that nobody waits for its next request either
                }
                result
            })?;
            let result = loop {
                let (op, body) = match next() {
                    Ok(Some(request)) => request,
                    Ok(None) => break Ok(()),
                    Err(e) => break Err(e),
                };
                if send.send(self.answer(op, &body)).is_err() {
                    break Ok(()); // the other thread has stopped, and has an error of its own
                }
            };
            drop(send);
            answers.join().unwrap_or(Ok(())).and(result)
        })
    }

    fn write_answers(&self, stream: &UnixStream, tickets: &mpsc::Receiver<Ticket<Vec<u8>>>) -> io::Result<()> {
        let mut to = BufWriter::new(stream);
        while let Ok(first) = tickets.recv() {
            let mut next = Some(first);
            while let Some(mut ticket) = next {
                let result = match ticket.take() {
                    Some(result) => result,
                    None => {
                        to.flush()?; // what is ready does not wait for what is not
                        ticket.wait()
                    }
                };
                match result {
                    Ok(body) => write_frame(&mut to, 0, &[&body])?,
                    Err(e) => {
                        self.counters.refused(e);
                        write_frame(&mut to, 1, &[&e.code().to_be_bytes()])?;
                    }
                }
                next = tickets.try_recv().ok();
            }
            to.flush()?;
        }
        Ok(())
    }

    fn answer(&self, op: u8, body: &[u8]) -> Ticket<Vec<u8>> {
        match op {
            SIGN => self.sign(body).unwrap_or_else(|e| Ticket::ready(Err(e))),
            KEYS => Ticket::ready(Ok(self
                .keys
                .iter()
                .flat_map(|k| {
                    let a = SignLater::authority(&k.batcher);
                    [&[k.name.len() as u8], k.name.as_bytes(), &(a.len() as u32).to_be_bytes()[1..], a].concat()
                })
                .collect())),
            COUNTERS => Ticket::ready(Ok(self.counters.to_string().into_bytes())),
            _ => Ticket::ready(Err(Refusal::Malformed)),
        }
    }

    /// A request: the name of the key, flags, the kind, the digest that the client computed, and the content.
    fn sign(&self, body: &[u8]) -> Result<Ticket<Vec<u8>>, Refusal> {
        let mut b = Cut::new(body);
        let n = b.number(1)? as usize;
        let name = b.take(n)?;
        let (flags, kind) = (b.number(1)? as u8, Kind::new(b.number(1)? as u8).ok_or(Refusal::Malformed)?);
        let n = b.number(1)? as usize;
        let statement = Statement { kind, digest: Digest::new(b.take(n)?)?, content: b.rest() };
        let key = self.keys.iter().find(|k| k.name.as_bytes() == name).ok_or(Refusal::UnknownAuthority)?;
        if !key.kinds.contains(&kind) {
            return Err(Refusal::NotAllowed);
        }
        self.statements.add(1);
        match flags {
            0 => Ok(key.batcher.submit(&statement)),
            ALONE => Ok(key.batcher.submit_alone(&statement)),
            _ => Err(Refusal::Malformed),
        }
    }
}
