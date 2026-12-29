use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

/// A text file that nobody else writes to until this is dropped.
pub(crate) struct Locked<'a> {
    path: &'a Path,
    pub file: File,
}

impl<'a> Locked<'a> {
    /// Wait until nobody else has this file. It is made if it does not exist.
    pub fn new(path: &'a Path) -> io::Result<Self> {
        loop {
            let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
            file.lock()?;
            let locked = Locked { path, file };
            // Whoever had it before may have put another file in its place.
            if fs::metadata(path).is_ok_and(|now| locked.file.metadata().is_ok_and(|m| id(&m) == id(&now))) {
                return Ok(locked);
            }
        }
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        // Closing the file is not enough if there was a `fork` in the meantime, because the child has it as well.
        let _ = self.file.unlock();
    }
}

#[cfg(unix)]
fn id(about: &Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (about.dev(), about.ino())
}

/// Files are only replaced on Unix.
#[cfg(not(unix))]
fn id(_: &Metadata) -> (u64, u64) {
    (0, 0)
}

/// How far a text file was read, to which several programs add lines.
///
/// Whoever writes has [`Locked`] it. Whoever only reads does not wait for that, so the last line may not be complete yet.
/// Then it does not count. Lines that were read never change or go away, unless another file takes the place of this one.
#[derive(Default)]
pub(crate) struct Lines {
    id: Option<(u64, u64)>,
    /// Not used, but no other file can get the same id while this one is open.
    _file: Option<File>,
    /// How many bytes were read, and how many lines that were.
    pub read: u64,
    pub count: usize,
    /// How many of the bytes are on the disk for certain, also if the machine stops.
    pub synced: u64,
    /// How long the file was when nothing in it was superfluous.
    pub needed: u64,
}

impl Lines {
    /// Whether there may be something new.
    pub fn changed(&self, path: &Path) -> io::Result<bool> {
        let now = fs::metadata(path)?;
        Ok(self.id != Some(id(&now)) || now.len() != self.read)
    }

    /// Everything that was not read yet. If this is another file than the last time, that is all of it.
    pub fn news(&mut self, file: &mut File) -> io::Result<String> {
        let now = file.metadata()?;
        if self.id != Some(id(&now)) || now.len() < self.read {
            *self = Lines { id: Some(id(&now)), _file: Some(file.try_clone()?), ..Lines::default() };
        }
        let mut news = Vec::new();
        file.seek(SeekFrom::Start(self.read))?;
        file.read_to_end(&mut news)?;
        Ok(String::from_utf8_lossy(&news).into_owned())
    }

    /// These lines were understood.
    pub fn advance(&mut self, lines: &str) {
        self.read += lines.len() as u64;
        self.count += lines.lines().count();
    }

    /// Take away a part of a line at the end. Whoever wrote it was stopped, or had no more room.
    pub fn cut(&self, to: &Locked<'_>) -> io::Result<()> {
        if to.file.metadata()?.len() > self.read { to.file.set_len(self.read) } else { Ok(()) }
    }

    /// Add lines at the end. They count as news.
    pub fn add(&self, to: &mut Locked<'_>, lines: &str) -> io::Result<()> {
        to.file.seek(SeekFrom::Start(self.read))?;
        to.file.write_all(lines.as_bytes())
    }

    /// Wait until everything that was read is on the disk.
    pub fn sync(&mut self, of: &Locked<'_>) -> io::Result<()> {
        if self.synced == self.read {
            return Ok(());
        }
        of.file.sync_data()?;
        if self.synced == 0 {
            sync_name(of.path); // this file may be new
        }
        self.synced = self.read;
        Ok(())
    }

    /// Put a new file with only these lines in the place of this one, of which everything was read. If that is not
    /// possible, for example because the directory belongs to somebody else, this one stays in use.
    #[cfg(unix)]
    pub fn replace(&mut self, old: &Locked<'_>, lines: &str) {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
        self.needed = self.read;
        let mut path = old.path.as_os_str().to_owned();
        path.push(".hapteron-new");
        let _ = fs::remove_file(&path); // from a program that was stopped while it did this
        let write = || {
            let about = old.file.metadata()?;
            let mut new = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
            new.write_all(lines.as_bytes())?;
            fchown(&new, Some(about.uid()), Some(about.gid()))?;
            new.set_permissions(about.permissions())?;
            new.sync_all()?;
            fs::rename(&path, old.path)?;
            io::Result::Ok(new)
        };
        match write().and_then(|new| Ok((id(&new.metadata()?), new))) {
            Ok((id, new)) => {
                sync_name(old.path);
                *self = Lines { id: Some(id), _file: Some(new), ..Lines::default() };
                self.advance(lines);
                (self.synced, self.needed) = (self.read, self.read);
            }
            Err(_) => drop(fs::remove_file(&path)),
        }
    }

    #[cfg(not(unix))]
    pub fn replace(&mut self, _: &Locked<'_>, _: &str) {
        self.needed = self.read;
    }
}

/// Wait until the name of a file is on the disk, too. Not every system can do this.
fn sync_name(path: &Path) {
    if let Some(directory) = path.parent() {
        let _ = File::open(directory).and_then(|d| d.sync_all());
    }
}
