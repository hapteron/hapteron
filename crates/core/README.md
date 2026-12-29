# Design Overview

This crate is the core of Hapteron. It decides whether something is proven, and it writes and reads streams. It contains no
algorithm, does no I/O, starts no threads, reads no clock and draws no random numbers. All of that comes in through
parameters, so it runs wherever Rust does, also without the standard library.

## Layers

| Layer | Where | What it knows |
|---|---|---|
| Applications | not part of Hapteron | what the messages mean |
| Other languages | `crates/ffi`, `bindings` | how to call the layers below |
| Threads, batches, caches, files, keys in another process | `crates/engine` | when to sign, but not what |
| Authorities, statements, streams | `crates/core` | algorithms only as numbers or names |
| Algorithms | `crates/awslc`, `crates/rustcrypto`, or your own | nothing about the other algorithms |

## Who Can Authorise Something

An authority is a byte string that says whose signatures count:

- a key, for any signature algorithm
- several authorities, of which all, one or a certain number have to sign. With two algorithms, both of them would have to
  be broken before somebody else can sign
- one key out of a list that is only known by its hash
- any of these with a restriction: only one kind of statement, only content that begins in a certain way, or only for a
  certain time. The last two are only available in Rust

## How One Signature Covers Many Statements

- **Lists.** The signature covers the root of a hash tree. The proof of a statement is the signature and the way from the
  statement to the root.
- **Grants.** An authority signs once that another one may sign for it until a certain time. If the other side records the
  grant, later proofs do not have to contain it.
- **Streams.** The source signs once to open a stream. After that, each message only costs a hash or a tag. A checkpoint is
  one signature for all messages since the one before, and for everything that came earlier.

Every signature is made in two steps: first the library says what has to be signed, and then it takes the signature. So the
private key can be in a hardware module, in a key service or in a browser, and messages do not have to wait for it.

## Four Kinds of Streams

| | Everything arrives in order, as with TCP or files | Messages get lost or change places, as with UDP |
|---|---|---|
| **The two sides share a key** | A tag of 16 bytes proves each message at once. With checkpoints, it can also be proven to others | A tag of 16 bytes proves each message at once. A message that comes again is refused, and so is one that is more than 1,024 positions late |
| **Everybody can read** | A checkpoint proves all messages before it | Each message comes with its hashes, and is proven at once if its checkpoint has arrived. The newest eight checkpoints count |

In a stream in order, one checkpoint may get lost or be damaged: the next one proves its messages too. If two in a row are
missing, nothing more is proven.

| Bytes | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | SLH-DSA-SHA2-128s |
|---|---|---|---|---|
| Authority: the public key and its algorithm | 1,317 | 1,957 | 2,597 | 37 |
| Proof of one statement | 2,421 | 3,310 | 4,628 | 7,857 |
| The same, made with a grant | 6,182 | 8,600 | 11,876 | 15,774 |
| The same, if the other side has recorded the grant | 2,473 | 3,362 | 4,680 | 7,909 |
| Opening of a stream | 2,543 | 3,432 | 4,750 | 7,979 |
| Opening of a stream with X-Wing | 3,735 | 4,624 | 5,942 | 9,171 |
| Checkpoint | 2,513 | 3,402 | 4,720 | 7,949 |

A message needs 24 bytes besides its content, and 16 more with a tag. If everybody can read and messages come in any order, it
needs 25 bytes and 32 for each hash: with 100 messages under one checkpoint, these are seven hashes.

The shared key begins with an invitation, in which the reader offers a new public key for ML-KEM or X-Wing. The source
answers when it opens the stream. The source always signs, and the reader does if it wants to say who it is.

## What Is Guaranteed

This holds as long as the algorithms in use are not broken and the private keys are not known to others.

- What is accepted was authorised by this authority, for this domain and this kind of statement.
- The accepted messages of a stream have the content, the order and the positions that the source gave them. No message is
  accepted twice.
- In a stream that arrives in order, it is noticed when messages are lost, inserted or exchanged, and when the end is
  missing.
- Evidence only proves what happened. A message cannot be passed off as part of another stream, or at another position.
- After a revocation, what was revoked is no longer accepted. This includes evidence from before.
- A stream that was opened with a grant does not outlast it: when the grant ends or is revoked, the reader accepts nothing
  more.

## What Is Not Guaranteed

- Who is behind a public key. The application has to find that out.
- That everything arrives. When messages get lost, there are gaps between the positions, and the application decides what
  to do about them.
- In a stream that everybody can read in order, messages are not proven until the next checkpoint arrives.
- With a shared key and without checkpoints, neither side can prove to others what the other one said, because both can
  make the tags.
- Only the content of messages is encrypted. Labels, both sides, and the number and size of the messages are visible.
- The opening of a stream can be sent again to another reader, unless it answers an invitation.
- A stream counts until the time in its opening, unless it is revoked. The application has to bring the revocation to
  every place that checks.
- An authority can end all its grants and streams at once. Single messages that it signed go on to count. If somebody else
  has used its key, this is not enough: they may have signed grants for later as well.
