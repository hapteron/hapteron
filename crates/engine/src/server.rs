use std::{
    fs,
    io::{self, BufReader, BufWriter, Read, Write},
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread,
};

use hapteron::{Cut, Domain, Kind, Refusal, Signer};

use crate::{Batcher, Counters, SignLater, Ticket};

pub(crate) const VERSION: u8 = 1;
pub(crate) const SIGN: u8 = 1;
pub(crate) const KEYS: u8 = 2;
pub(crate) const COUNTERS: u8 = 3;

/// The longest request or answer.
const MOST: usize = (1 << 24) + 1024;

/// How many answers a client may owe to read before it has to wait.
const AHEAD: usize = 4096;

/// A key that a [`Server`] keeps, and what may be signed with it.
pub struct Served {
    /// What clients call it: 1 to 255 bytes.
    pub name: String,
    /// What signs.
    pub signer: Box<dyn Signer>,
    /// The kinds of statements that clients may ask for. Leave out [`Kind::Grant`] and the revocations unless a client
    /// needs them. Never add [`Kind::List`]: whoever may sign lists may sign anything.
    pub kinds: Vec<Kind>,
}

struct Shelf {
    name: String,
    batcher: Batcher,
    kinds: Vec<Kind>,
}

/// Keeps private keys in a process of its own and signs for others.
///
/// Clients send the kind and the content of a statement, never a digest, so the server knows what it signs. It decides
/// about the domain and the kinds. Statements from all clients share signatures, as with any [`Batcher`].
pub struct Server {
    keys: Arc<Vec<Shelf>>,
    counters: Counters,
}

pub(crate) fn read_frame(from: &mut impl Read) -> io::Result<Option<(u8, Vec<u8>)>> {
    let mut head = [0; 6];
    if from.read(&mut head[..1])? == 0 {
        return Ok(None);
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
        let shelf =
            |k: Served| Shelf { batcher: Batcher::new(domain.clone(), k.signer, most), name: k.name, kinds: k.kinds };
        Server { keys: Arc::new(keys.into_iter().map(shelf).collect()), counters }
    }

    /// Listen on a socket that only the same user can open.
    pub fn bind(path: impl AsRef<Path>) -> io::Result<UnixListener> {
        let path = path.as_ref();
        if path.exists() {
            if UnixStream::connect(path).is_ok() {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            fs::remove_file(path)?; // left behind by a server that is gone
        }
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

    /// Serve everybody who connects, for ever.
    pub fn serve(&self, listener: &UnixListener) -> io::Result<()> {
        for stream in listener.incoming() {
            let (stream, keys, counters) = (stream?, self.keys.clone(), self.counters.clone());
            counters.counter("connections").add(1);
            thread::Builder::new().name("hapteron-client".into()).spawn(move || {
                if client(&stream, &keys, &counters).is_err() {
                    counters.counter("connections, broken").add(1);
                }
            })?;
        }
        Ok(())
    }
}

/// Read requests as fast as they come, and answer them in the same order.
fn client(stream: &UnixStream, keys: &[Shelf], counters: &Counters) -> io::Result<()> {
    let (send, receive) = mpsc::sync_channel::<Ticket<Vec<u8>>>(AHEAD);
    thread::scope(|s| {
        let answers = s.spawn(move || {
            let mut to = BufWriter::new(stream);
            while let Ok(first) = receive.recv() {
                let mut next = Some(first);
                while let Some(ticket) = next {
                    match ticket.wait() {
                        Ok(body) => write_frame(&mut to, 0, &[&body])?,
                        Err(e) => {
                            counters.refused(e);
                            write_frame(&mut to, 1, &[&e.code().to_be_bytes()])?;
                        }
                    }
                    next = receive.try_recv().ok();
                }
                to.flush()?;
            }
            Ok(())
        });
        let mut from = BufReader::new(stream);
        let result = loop {
            match read_frame(&mut from) {
                Ok(Some((op, body))) => {
                    if send.send(answer(op, &body, keys, counters)).is_err() {
                        break Ok(());
                    }
                }
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        drop(send);
        answers.join().unwrap_or(Ok(())).and(result)
    })
}

fn answer(op: u8, body: &[u8], keys: &[Shelf], counters: &Counters) -> Ticket<Vec<u8>> {
    let sign = || -> Result<Ticket<Vec<u8>>, Refusal> {
        let mut b = Cut::new(body);
        let n = b.number(1)? as usize;
        let name = b.take(n)?;
        let kind = Kind::new(b.number(1)? as u8).ok_or(Refusal::Malformed)?;
        let key = keys.iter().find(|k| k.name.as_bytes() == name).ok_or(Refusal::UnknownAuthority)?;
        if !key.kinds.contains(&kind) {
            return Err(Refusal::NotAllowed);
        }
        counters.counter("statements").add(1);
        Ok(key.batcher.submit(kind, b.rest().to_vec()))
    };
    match op {
        SIGN => sign().unwrap_or_else(|e| Ticket::ready(Err(e))),
        KEYS => Ticket::ready(Ok(keys
            .iter()
            .flat_map(|k| {
                let a = SignLater::authority(&k.batcher);
                [&[k.name.len() as u8], k.name.as_bytes(), &(a.len() as u32).to_be_bytes()[1..], a].concat()
            })
            .collect())),
        COUNTERS => Ticket::ready(Ok(counters.to_string().into_bytes())),
        _ => Ticket::ready(Err(Refusal::Malformed)),
    }
}
