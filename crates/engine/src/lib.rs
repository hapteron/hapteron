//! What a program needs around `hapteron`: threads, batches, caches, counters, and keys that live in another process.
//!
//! Signatures are slow, so they never stand in the way of messages. Whatever waits when a signer becomes free is signed
//! together, and whatever waits when a checker becomes free is checked together. There are no timers to tune: with little
//! to do, everything is signed at once, and the more there is to do, the more a single signature covers.
//!
//! * [`Batcher`] signs statements from many threads with few signatures. [`Remote`] does the same with a key in another
//!   process, which [`Server`] is made for.
//! * [`Publisher`] is a [`Source`](hapteron::Source) that gets its checkpoints signed in the background.
//! * [`Follower`] is a [`Reader`](hapteron::Reader) that has checkpoints checked in the background.
//! * [`Store`] remembers grants and revocations in a file.
//! * [`Cached`] checks a signature that is shown again and again only once.
//! * [`Counters`] show what is going on.
//!
//! Everything can also run without a thread of its own: see [`Batcher::manual`] and [`Pool::new`]. Frames go in and come
//! out as bytes. How they travel is up to the program.
//!
//! After `fork`, a child can go on to use a [`Batcher`], a [`Remote`] or a [`Pool`] of its parent. The same is true for a
//! [`Store`], but no other thread of the parent may use it at that moment. A stream belongs to one process: only one of
//! the two may go on with it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod batcher;
mod cache;
mod counters;
mod follower;
mod hex;
mod key_file;
mod lines;
mod place;
mod pool;
mod process;
mod publisher;
#[cfg(unix)]
mod remote;
#[cfg(unix)]
mod server;
mod store;
mod ticket;

pub use batcher::{Batcher, SignLater};
pub use cache::Cached;
pub use counters::{Counter, Counters, Watched, watch_keys};
pub use follower::{Follower, Received};
pub use key_file::{SIGNATURES, open_key_file, read_key_file, write_key_file};
pub use place::{Place, clock};
pub use pool::Pool;
pub use publisher::Publisher;
#[cfg(unix)]
pub use remote::Remote;
#[cfg(unix)]
pub use server::{Served, Server};
pub use store::Store;
pub use ticket::{Promise, Ticket, promise};
