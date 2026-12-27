use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::{Mutex, PoisonError, RwLock},
};

use hapteron::{Change, Digest, Domain, Memory, Registry, Status};

/// Remembers grants and revocations, in memory and in a file, for all threads of a program.
///
/// The file is a list of what was learned, one line each. It is only ever appended to. Whoever can write to it can make
/// this program forget a revocation, so protect it like the program itself.
pub struct Store {
    domain: Domain,
    registry: RwLock<Registry>,
    file: Option<Mutex<File>>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16);
    let pairs = s.as_bytes().chunks(2);
    pairs.map(|p| if let [a, b] = p { Some((digit(*a)? * 16 + digit(*b)?) as u8) } else { None }).collect()
}

fn write(change: &Change) -> String {
    match change {
        Change::Epoch { authority, epoch } => format!("epoch {} {epoch}\n", hex(authority)),
        Change::Status { digest, status: Status::Revoked } => format!("revoked {}\n", hex(digest)),
        Change::Status { digest, .. } => format!("recorded {}\n", hex(digest)),
        Change::Known { authority } => format!("known {}\n", hex(authority)),
    }
}

fn read(line: &str) -> Option<Change> {
    let mut words = line.split(' ');
    let (kind, bytes) = (words.next()?, unhex(words.next()?)?);
    let digest = || Digest::new(&bytes).ok();
    let change = match kind {
        "epoch" => Change::Epoch { authority: digest()?, epoch: words.next()?.parse().ok()? },
        "revoked" => Change::Status { digest: digest()?, status: Status::Revoked },
        "recorded" => Change::Status { digest: digest()?, status: Status::Recorded },
        "known" => Change::Known { authority: bytes },
        _ => return None,
    };
    words.next().is_none().then_some(change)
}

impl Store {
    /// Only in memory.
    pub fn new(domain: Domain) -> Self {
        Store { domain, registry: RwLock::default(), file: None }
    }

    /// In this file as well. It is made if it does not exist. A line that is not complete, because the machine stopped
    /// while it was written, is taken away. Anything else that cannot be read is an error.
    pub fn open(domain: Domain, path: impl AsRef<Path>) -> io::Result<Self> {
        let mut file = OpenOptions::new().read(true).append(true).create(true).open(path)?;
        let mut text = String::new();
        file.read_to_string(&mut text)?;
        let whole = text.rfind('\n').map_or(0, |i| i + 1);
        file.set_len(whole as u64)?;
        file.seek(SeekFrom::End(0))?;
        let mut registry = Registry::new();
        for (i, line) in text[..whole].lines().enumerate() {
            let wrong = || io::Error::new(io::ErrorKind::InvalidData, format!("line {} cannot be read", i + 1));
            registry.apply(&domain, &read(line).ok_or_else(wrong)?);
        }
        Ok(Store { domain, registry: RwLock::new(registry), file: Some(Mutex::new(file)) })
    }

    /// Remember something: see [`Registry::apply`]. It counts from now on, and when this returns without an error, also
    /// after the program or the machine was stopped.
    pub fn apply(&self, change: &Change) -> io::Result<()> {
        self.registry.write().unwrap_or_else(PoisonError::into_inner).apply(&self.domain, change);
        if let Some(file) = &self.file {
            let mut file = file.lock().unwrap_or_else(PoisonError::into_inner);
            file.write_all(write(change).as_bytes())?;
            file.sync_data()?;
        }
        Ok(())
    }

    fn read<T>(&self, f: impl FnOnce(&Registry) -> T) -> T {
        f(&self.registry.read().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Memory for Store {
    fn epoch(&self, authority: &[u8]) -> u64 {
        self.read(|r| r.epoch(authority))
    }
    fn status(&self, digest: &[u8]) -> Status {
        self.read(|r| r.status(digest))
    }
    fn known(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.read(|r| r.known(id))
    }
    fn version(&self) -> Option<u64> {
        self.read(Memory::version)
    }
}
