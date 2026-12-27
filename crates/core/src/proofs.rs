//! What the proofs for combined authorities look like. Each function goes with the one of the same name that makes the
//! authority. The signers of this crate use them, and so can a program whose keys are somewhere else.

use alloc::vec::Vec;

use crate::{Digest, Refusal, Tree, bytes::put_sized};

/// For a key: its signature of the digest of the statement.
pub fn key(signature: &[u8]) -> Vec<u8> {
    [&[0], signature].concat()
}

/// For a restriction. `witness` shows that the statement stays within it.
pub fn restrict(witness: &[u8], proof: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut p = alloc::vec![0];
    put_sized(&mut p, witness)?;
    p.extend_from_slice(proof);
    Ok(p)
}

/// For a threshold: the proofs of all members in their order, and an empty one for each that did not take part.
pub fn threshold(proofs: &[&[u8]]) -> Result<Vec<u8>, Refusal> {
    let mut p = alloc::vec![0];
    proofs.iter().try_for_each(|part| put_sized(&mut p, part))?;
    Ok(p)
}

/// For a list: `member` is entry `i`.
pub fn list(list: &Tree, i: usize, member: &[u8], proof: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut p = way(0, list, i);
    put_sized(&mut p, member)?;
    p.extend_from_slice(proof);
    Ok(p)
}

/// For a grantor, but made by the one that got the grant. `evidence` is what the grantor signed.
pub fn granted(grantee: &[u8], since: u64, until: u64, evidence: &[u8], proof: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut p = grant(1, since, until);
    put_sized(&mut p, grantee)?;
    put_sized(&mut p, evidence)?;
    p.extend_from_slice(proof);
    Ok(p)
}

/// The same for verifiers that recorded the grant and know the grantee, so that neither has to be shown.
pub fn recorded(grantee: &Digest, since: u64, until: u64, proof: &[u8]) -> Vec<u8> {
    let mut p = grant(2, since, until);
    p.extend_from_slice(&[0; 3]);
    p.extend_from_slice(grantee);
    p.extend_from_slice(proof);
    p
}

fn grant(form: u8, since: u64, until: u64) -> Vec<u8> {
    let mut p = alloc::vec![form];
    p.extend_from_slice(&since.to_be_bytes());
    p.extend_from_slice(&until.to_be_bytes());
    p
}

/// The way from entry `i` of a tree to its root.
pub(crate) fn way(form: u8, tree: &Tree, i: usize) -> Vec<u8> {
    let path: Vec<(bool, Digest)> = tree.path(i).collect();
    let bits = path.iter().enumerate().fold(0u32, |b, (level, (right, _))| b | u32::from(*right) << level);
    let mut p = alloc::vec![form, path.len() as u8];
    p.extend_from_slice(&bits.to_be_bytes());
    path.iter().for_each(|(_, d)| p.extend_from_slice(d));
    p
}
