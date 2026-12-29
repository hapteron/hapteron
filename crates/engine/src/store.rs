use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{
        Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Instant,
};

use hapteron::{Change, Digest, Domain, Memory, Registry, Status};

use crate::{
    clock,
    hex::{hex, unhex},
    lines::{Lines, Locked},
    process::PerProcess,
};

/// How long to rely on memory before looking at the file again, in milliseconds.
const PAUSE: u64 = 100;

/// How long a grant is kept after its end, in seconds, because not all clocks are right.
const DAY: u64 = 86_400;

/// A file that is in use and shorter than this is not worth the effort to write it again.
const SHORT: u64 = 1 << 16;

/// Remembers grants and revocations, in memory and in a file, for all threads of a program.
///
/// Several programs can use the same file at the same time. What one of them has written counts in the others 100
/// milliseconds later at the latest.
///
/// Grants that ended more than a day ago are dropped, by the clock of the system. All the rest stays for ever.
///
/// The file has one line for each change:
///
/// ```text
/// epoch AUTHORITY NUMBER          the hash of an authority, and its epoch
/// revoked DIGEST                  the digest of a grant or a stream
/// recorded DIGEST UNTIL GRANTEE   the digest of a grant, its last second, and who got it, in full
/// known AUTHORITY                 in full
/// ```
///
/// New lines are added at the end. When the file is opened, and whenever it has become twice as long, it is replaced by
/// one without the grants that are dropped. Whoever can write to it can make these programs forget a revocation, so
/// protect it like the programs themselves.
pub struct Store {
    domain: Domain,
    contents: RwLock<Contents>,
    /// The one of the registry. Readers ask for it with every message, so it is there without a lock.
    version: AtomicU64,
    disk: Option<Disk>,
}

#[derive(Default)]
struct Contents {
    registry: Registry,
    /// Lines that are not in the file yet.
    unwritten: Vec<String>,
    /// How many grants there were after some had been dropped.
    grants: usize,
}

struct Disk {
    path: PathBuf,
    writes: bool,
    start: Instant,
    /// When somebody looked at the file, in milliseconds after `start`.
    looked: AtomicU64,
    /// A child after a `fork` reads the file from the beginning.
    lines: PerProcess<Mutex<Lines>>,
}

fn write(change: &Change) -> String {
    match change {
        Change::Epoch { authority, epoch } => format!("epoch {} {epoch}\n", hex(authority)),
        Change::Revoked { digest } => format!("revoked {}\n", hex(digest)),
        Change::Recorded { digest, until, grantee } => format!("recorded {} {until} {}\n", hex(digest), hex(grantee)),
        Change::Known { authority } => format!("known {}\n", hex(authority)),
    }
}

/// What a line says. Before there were ends in this file, a recorded grant had only its digest. Such a line says nothing
/// now, and the grant has to be recorded again.
fn read(line: &str) -> Option<Option<Change>> {
    let mut words = line.split(' ');
    let (kind, bytes) = (words.next()?, unhex(words.next()?)?);
    let digest = || Digest::new(&bytes).ok();
    let change = match (kind, words.next()) {
        ("epoch", Some(n)) => Change::Epoch { authority: digest()?, epoch: n.parse().ok()? },
        ("revoked", None) => Change::Revoked { digest: digest()? },
        ("recorded", None) => return digest().map(|_| None),
        ("recorded", Some(n)) => {
            Change::Recorded { digest: digest()?, until: n.parse().ok()?, grantee: unhex(words.next()?)? }
        }
        ("known", None) => Change::Known { authority: bytes },
        _ => return None,
    };
    words.next().is_none().then_some(Some(change))
}

/// Whether a line can begin like this.
fn begins(part: &str) -> bool {
    ["epoch ", "revoked ", "recorded ", "known "].iter().any(|k| part.starts_with(k) || k.starts_with(part))
}

fn about(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

impl Contents {
    fn drop_ended(&mut self) {
        self.registry.drop_ended(clock().saturating_sub(DAY));
        self.grants = self.registry.grants();
    }

    fn lines(&self) -> impl Iterator<Item = String> + '_ {
        self.registry.changes().map(|c| write(&c))
    }
}

impl Disk {
    fn lines(&self) -> MutexGuard<'_, Lines> {
        self.lines.get().lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Store {
    /// Only in memory.
    pub fn new(domain: Domain) -> Self {
        Store { domain, contents: RwLock::default(), version: AtomicU64::new(0), disk: None }
    }

    /// In this file as well. It is made if it does not exist. If a program was stopped while it wrote the last line, that
    /// one is taken away. Anything else that cannot be read is an error.
    pub fn open(domain: Domain, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let open = || {
            OpenOptions::new().append(true).create(true).open(path)?;
            let store = Self::at(domain, path, true)?;
            if let Some(disk) = &store.disk {
                // If `path` is a link, the file is replaced and not the link.
                let mut file = Locked::new(&disk.path)?;
                let mut lines = disk.lines();
                store.learn(&mut lines, &mut file.file)?;
                lines.cut(&file)?;
                store.tidy(&mut lines, &file);
            }
            Ok(store)
        };
        open().map_err(|e| about(path, &e))
    }

    /// Follow what others write to this file, which has to exist, and never write to it.
    pub fn read_only(domain: Domain, path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let open = || {
            let store = Self::at(domain, path, false)?;
            if let Some(disk) = &store.disk {
                store.learn(&mut disk.lines(), &mut File::open(path)?)?;
            }
            Ok(store)
        };
        open().map_err(|e| about(path, &e))
    }

    fn at(domain: Domain, path: &Path, writes: bool) -> io::Result<Self> {
        let path = fs::canonicalize(path)?; // it stays the same if the program changes its directory
        let disk =
            Disk { path, writes, start: Instant::now(), looked: AtomicU64::new(0), lines: PerProcess::default() };
        Ok(Store { disk: Some(disk), ..Self::new(domain) })
    }

    /// Remember something: see [`Registry::apply`].
    ///
    /// It counts from now on. If it cannot be written to the file, for example because the disk is full, the result is an
    /// error, but it counts all the same and is written together with the next change.
    ///
    /// If there is no error, a revocation also counts after the program or the machine has stopped. A recorded grant may
    /// get lost when the machine stops. It can be recorded again.
    pub fn apply(&self, change: &Change) -> io::Result<()> {
        let mut contents = self.contents_mut();
        let new = self.add(&mut contents, change);
        if contents.registry.grants() > 1000.max(2 * contents.grants) {
            contents.drop_ended();
        }
        let Some(disk) = &self.disk else { return Ok(()) };
        if new {
            contents.unwritten.push(write(change));
        }
        let nothing = contents.unwritten.is_empty();
        drop(contents);
        let lasts = matches!(change, Change::Epoch { .. } | Change::Revoked { .. });
        if nothing && !lasts {
            return Ok(());
        }
        self.write(disk, lasts).map_err(|e| about(&disk.path, &e))
    }

    fn add(&self, contents: &mut Contents, change: &Change) -> bool {
        let new = contents.registry.apply(&self.domain, change);
        self.version.store(contents.registry.version().unwrap_or(0), Relaxed);
        new
    }

    /// Write what is not written yet.
    fn write(&self, disk: &Disk, lasts: bool) -> io::Result<()> {
        if !disk.writes {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "this store is only read"));
        }
        let lines = disk.lines();
        if lines.synced == lines.read && self.contents().unwritten.is_empty() {
            return Ok(()); // another thread has done it, or another program
        }
        drop(lines); // nobody else needs to wait for the file
        let mut file = Locked::new(&disk.path)?;
        let mut lines = disk.lines();
        self.learn(&mut lines, &mut file.file)?;
        lines.cut(&file)?;
        let unwritten = self.contents().unwritten.concat();
        if !unwritten.is_empty() {
            let result = lines.add(&mut file, &unwritten);
            // After an error, some of the lines can be there, and a part of one.
            self.learn(&mut lines, &mut file.file)?;
            lines.cut(&file)?;
            result?;
        }
        if lines.read > SHORT.max(2 * lines.needed) {
            self.tidy(&mut lines, &file);
        }
        if lasts { lines.sync(&file) } else { Ok(()) }
    }

    /// Learn the lines that were not read yet.
    fn learn(&self, lines: &mut Lines, file: &mut File) -> io::Result<()> {
        let text = lines.news(file)?;
        let (news, part) = text.split_at(text.rfind('\n').map_or(0, |end| end + 1));
        let changes: Vec<_> = news.lines().map(read).collect();
        let mut contents = self.contents_mut();
        for change in changes.iter().flatten().flatten() {
            self.add(&mut contents, change);
        }
        let wrong = changes.iter().position(Option::is_none);
        if let Some(i) = wrong.or((!begins(part)).then_some(changes.len())) {
            let why = format!("line {} cannot be read", lines.count + i + 1);
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        let there: HashSet<&str> = news.split_inclusive('\n').collect();
        if lines.read == 0 {
            // This is another file than before. It may not say everything that is known here.
            contents.drop_ended();
            contents.unwritten = contents.lines().filter(|l| !there.contains(&l[..])).collect();
            lines.needed = news.len() as u64;
        } else {
            contents.unwritten.retain(|l| !there.contains(&l[..]));
        }
        lines.advance(news);
        Ok(())
    }

    /// Drop what does not count any more, also from the file.
    fn tidy(&self, lines: &mut Lines, file: &Locked<'_>) {
        self.contents_mut().drop_ended();
        let needed: String = self.contents().lines().collect();
        if (needed.len() as u64) < lines.read { lines.replace(file, &needed) } else { lines.needed = lines.read }
    }

    /// See what others have written, if nobody has looked for a while.
    fn look(&self) {
        let Some(disk) = &self.disk else { return };
        let (now, last) = (disk.start.elapsed().as_millis() as u64, disk.looked.load(Relaxed));
        if now < last + PAUSE || disk.looked.compare_exchange(last, now, Relaxed, Relaxed).is_err() {
            return;
        }
        let mut lines = match disk.lines.get().try_lock() {
            Ok(lines) => lines,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return, // somebody writes, and reads before that
        };
        // An error does not change what is known. Whoever writes next hears about it.
        if lines.changed(&disk.path).unwrap_or(false) {
            let _ = File::open(&disk.path).and_then(|mut file| self.learn(&mut lines, &mut file));
        }
    }

    fn contents(&self) -> RwLockReadGuard<'_, Contents> {
        self.contents.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn contents_mut(&self) -> RwLockWriteGuard<'_, Contents> {
        self.contents.write().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Memory for Store {
    fn epoch(&self, authority: &[u8]) -> u64 {
        self.look();
        self.contents().registry.epoch(authority)
    }
    fn status(&self, digest: &[u8]) -> Status {
        self.look();
        self.contents().registry.status(digest)
    }
    fn known(&self, id: &[u8]) -> Option<Vec<u8>> {
        self.look();
        self.contents().registry.known(id)
    }
    fn version(&self) -> Option<u64> {
        self.look();
        Some(self.version.load(Relaxed))
    }
}
