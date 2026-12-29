//! Did this authority authorise these bytes?
//!
//! Post-quantum signatures are large and slow. This crate lets a source sign rarely and still prove every message:
//! with a tag of 16 bytes to a reader that shares a key, with a few hashes to anybody.
//!
//! There are three layers, and each knows only the one below it.
//!
//! 1. [`Modules`] are the algorithms. The crate contains none. Each has a number or a name and is passed in.
//! 2. [`World::verify`] answers whether an *authority* authorised a *statement*. An authority is a key, several keys, one
//!    out of a list of keys behind a hash, or a narrower version of any of these.
//! 3. [`Source`] and [`Reader`] turn a stream of messages into few statements.
//!
//! The crate does no I/O, starts no threads, reads no clock and draws no random numbers. All of that comes in through
//! parameters. A message is a byte string that is never looked into.
//!
//! The rules are written in Lean, with proofs, in `lean/`. This includes every byte of a frame.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

mod authority;
mod bytes;
mod domain;
mod evidence;
mod frame;
mod grant;
mod invitation;
mod limits;
mod module;
pub mod proofs;
mod reader;
mod refusal;
mod registry;
mod signer;
mod source;
mod tree;
mod verify;

pub use authority::{all, any, hidden, key, list, restrict, restrict_to_kind, threshold};
pub use bytes::{Cut, Digest, Secret};
pub use domain::{Digester, Domain, Kind, Statement};
pub use evidence::Shown;
pub use frame::{BEFORE, HEAD, Header, Opening, Order, Type};
pub use grant::{Grant, Revocation};
pub use invitation::{Answer, Asked, Invitation};
pub use limits::{BeginsWith, Window as TimeWindow};
pub use module::{Agreement, Hash, Hashing, Id, Key, Limit, Modules, Moment, Seal, Sealing, numbers};
pub use reader::{Author, Checked, Claim, Event, Expect, Reader, check};
pub use refusal::Refusal;
pub use registry::{Change, Registry};
pub use signer::{Bundle, Delegate, Group, Limited, Listed, Member, Native, Signer, prove_all};
pub use source::{Batch, Draft, Source, Terms};
pub use tree::Tree;
pub use verify::{Memory, Nothing, Signers, Status, World};
