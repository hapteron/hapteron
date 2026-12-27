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
  certain time

## How One Signature Covers Many Statements

- **Lists.** The signature covers the root of a hash tree. The proof of a statement is the signature and the way from the
  statement to the root.
- **Grants.** An authority signs once that another one may sign for it until a certain time. If the other side records the
  grant, later proofs do not have to show it again.
- **Streams.** The source signs once to open a stream. After that, each message only costs a hash or a tag. A checkpoint is
  one signature for all messages since the one before, and for everything that came earlier.

Every signature is made in two steps: first the library says what has to be signed, and then it takes the signature. So the
private key can be in a hardware module, in a key service or in a browser, and messages do not have to wait for it.

## Four Kinds of Streams

| | Everything arrives in order, as with TCP or files | Messages get lost or change places, as with UDP |
|---|---|---|
| **The two sides share a key** | A tag of 16 bytes proves each message at once. With checkpoints, it can also be proven to others | A tag of 16 bytes proves each message at once, and a message that comes again is refused |
| **Everybody can read** | A checkpoint proves all messages before it | Each message comes with its hashes and is proven by itself |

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
