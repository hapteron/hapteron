use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use hapteron::{Secret, numbers::*};

use crate::hex::{hex, unhex};

/// The signature algorithms that a file with a private key can have, and their names there.
pub const SIGNATURES: [(&str, i32); 6] = [
    ("ml-dsa-44", ML_DSA_44),
    ("ml-dsa-65", ML_DSA_65),
    ("ml-dsa-87", ML_DSA_87),
    ("slh-dsa-sha2-128s", SLH_DSA_SHA2_128S),
    ("ed25519", ED25519),
    ("p-256", P256),
];

fn about(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// Read a file with a private key: the number of its algorithm, and the key. On Unix, this refuses a file that others can
/// read.
pub fn open_key_file(path: impl AsRef<Path>) -> io::Result<(i32, Secret)> {
    let open = || {
        let mut file = File::open(path.as_ref())?;
        let about = file.metadata()?;
        #[cfg(unix)]
        if std::os::unix::fs::MetadataExt::mode(&about) & 0o077 != 0 {
            let why = "others can read this private key, so use chmod 600";
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, why));
        }
        // With enough room from the beginning, no copies stay behind in memory.
        let mut content = Vec::with_capacity(about.len() as usize + 1);
        file.read_to_end(&mut content)?;
        let why = "this is not a private key, or its algorithm is not known here";
        read_key_file(&Secret::new(content)).ok_or(io::Error::new(io::ErrorKind::InvalidData, why))
    };
    open().map_err(|e| about(path.as_ref(), &e))
}

/// The same for the content of such a file. It is text. Empty lines and lines that begin with `#` do not count. The first
/// other line has the name of the algorithm, a space, and the private key in hexadecimal digits.
pub fn read_key_file(content: &[u8]) -> Option<(i32, Secret)> {
    let mut lines = str::from_utf8(content).ok()?.lines().map(str::trim);
    let (name, private) = lines.find(|l| !l.is_empty() && !l.starts_with('#'))?.split_once(' ')?;
    let (_, algorithm) = SIGNATURES.iter().find(|(n, _)| *n == name)?;
    Some((*algorithm, Secret::new(unhex(private.trim())?)))
}

/// Write a private key to a new file that only this user can read.
pub fn write_key_file(path: impl AsRef<Path>, algorithm: i32, private: &[u8]) -> io::Result<()> {
    let path = path.as_ref();
    write(path, algorithm, private).map_err(|e| about(path, &e))
}

fn write(path: &Path, algorithm: i32, private: &[u8]) -> io::Result<()> {
    let (name, _) = SIGNATURES.iter().find(|(_, id)| *id == algorithm).ok_or(io::ErrorKind::InvalidInput)?;
    let begin = format!("# A private key for hapteron. Whoever has it can sign.\n{name} ");
    let private = Secret::new(hex(private).into_bytes());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let parts = [begin.as_bytes(), &private, b"\n"];
    let result = parts.iter().try_for_each(|p| file.write_all(p)).and_then(|()| file.sync_all());
    if result.is_err() {
        let _ = fs::remove_file(path); // nobody can use a part of a key
    }
    result
}
