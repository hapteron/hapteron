//! An authority is a byte string that says who can authorise. These functions write one.

use alloc::vec::Vec;

use crate::{Domain, Id, Kind, Refusal, bytes::put_sized, numbers};

/// The holder of a key.
pub fn key(id: Id<'_>, public: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut a = alloc::vec![1];
    id.write(&mut a)?;
    a.extend_from_slice(public);
    Ok(a)
}

/// Another authority, but only within a limit.
pub fn restrict(id: Id<'_>, params: &[u8], inner: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut a = alloc::vec![2];
    id.write(&mut a)?;
    put_sized(&mut a, params)?;
    a.extend_from_slice(inner);
    Ok(a)
}

/// Another authority, but only for one kind of statement in this domain. `hash` has to name the hash function of the domain.
pub fn restrict_to_kind(domain: &Domain, hash: Id<'_>, kind: Kind, inner: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut params = Vec::new();
    hash.write(&mut params)?;
    params.extend_from_slice(&domain.beginning(Some(kind)));
    restrict(Id::Number(numbers::BEGINS_WITH), &params, inner)
}

/// At least `need` of these, together.
pub fn threshold(need: u8, among: &[&[u8]]) -> Result<Vec<u8>, Refusal> {
    let count = u8::try_from(among.len()).map_err(|_| Refusal::TooLong)?;
    if need == 0 || need > count {
        return Err(Refusal::WrongForm);
    }
    let mut a = alloc::vec![3, need, count];
    among.iter().try_for_each(|m| put_sized(&mut a, m))?;
    Ok(a)
}

/// All of these: safe as long as one of the algorithms is.
pub fn all(among: &[&[u8]]) -> Result<Vec<u8>, Refusal> {
    threshold(u8::try_from(among.len()).map_err(|_| Refusal::TooLong)?, among)
}

/// Any of these: still at work when one of them is lost.
pub fn any(among: &[&[u8]]) -> Result<Vec<u8>, Refusal> {
    threshold(1, among)
}

/// Any authority from a list that is known by its hash only. See [`Tree`](crate::Tree).
pub fn list(hash: Id<'_>, root: &[u8]) -> Result<Vec<u8>, Refusal> {
    let mut a = alloc::vec![4];
    hash.write(&mut a)?;
    a.extend_from_slice(root);
    Ok(a)
}

/// An authority known by its hash only: a list with one entry. `hash` has to name the hash function of the domain.
pub fn hidden(domain: &Domain, hash: Id<'_>, authority: &[u8]) -> Result<Vec<u8>, Refusal> {
    list(hash, &domain.id(authority))
}
