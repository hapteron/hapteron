//! What the samples share. An application brings the transport and the storage. Frames begin with their length, so any
//! stream of bytes can carry them.

use std::io::{self, Read};

use hapteron::{HEAD, Header, Id, Native, numbers::SHA_256};
use hapteron_engine::Place;

/// The algorithms of AWS-LC, and a name for the place where the proofs count.
pub fn place(name: &str) -> Place {
    let modules = hapteron_awslc::modules();
    let domain = modules.domain(Id::Number(SHA_256), name.as_bytes()).expect("a short name");
    Place::new(modules, domain)
}

/// A new key. A program that runs for longer reads it from a file, or asks a `hapterond`.
pub fn new_key(algorithm: i32) -> Native {
    hapteron_awslc::new_key(algorithm).expect("a known algorithm")
}

/// Read one frame into `buffer`. `false`: there are no more.
pub fn read_frame(from: &mut impl Read, buffer: &mut Vec<u8>) -> io::Result<bool> {
    buffer.resize(HEAD, 0);
    if from.read(&mut buffer[..1])? == 0 {
        return Ok(false);
    }
    from.read_exact(&mut buffer[1..HEAD])?;
    let head = Header::read(buffer).map_err(io::Error::other)?.ok_or(io::ErrorKind::InvalidData)?;
    buffer.resize(head.length as usize, 0);
    from.read_exact(&mut buffer[HEAD..])?;
    Ok(true)
}
