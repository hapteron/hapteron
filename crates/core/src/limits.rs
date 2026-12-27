use crate::{Cut, Id, Limit, Moment, domain::run};

/// Only messages that are the hash of something with a fixed beginning.
///
/// The parameters are the hash function and the beginning, the witness is the rest. With
/// [`Domain::beginning`](crate::Domain::beginning) this limits a key to one domain, or to one kind of statement.
pub struct BeginsWith;

impl Limit for BeginsWith {
    fn allow(&self, at: &Moment<'_>, params: &[u8], message: &[u8], witness: &[u8]) -> bool {
        let mut cut = Cut::new(params);
        let Ok(hash) = Id::read(&mut cut).and_then(|id| at.modules.hash(id)) else { return false };
        *run(&**hash, &[cut.rest(), witness]) == *message
    }
}

/// Only from one time to another, both included. The parameters are the two times, eight bytes each.
pub struct Window;

impl Limit for Window {
    fn allow(&self, at: &Moment<'_>, params: &[u8], _message: &[u8], witness: &[u8]) -> bool {
        let mut cut = Cut::new(params);
        let (Ok(from), Ok(until), Ok(())) = (cut.number(8), cut.number(8), cut.end()) else { return false };
        witness.is_empty() && from <= at.now && at.now <= until
    }
}
