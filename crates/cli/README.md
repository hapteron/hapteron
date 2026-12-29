# Command Line Tool and Signing Process

`hapteron` makes keys, proofs and grants, checks them, and measures how fast everything is. `hapterond` keeps private keys
in a process of its own and signs for other programs. Without arguments, both explain how to use them.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Signing a File

```sh
hapteron keygen ml-dsa-65 my.key > my.authority       # makes a private key and prints the public side of it
echo "hello" > message
hapteron sign example my.key message message.proof    # proves that my.key authorised this file
hapteron verify example my.authority message message.proof
hapteron show my.authority
```

`example` is the domain, a name for the place where the proof counts. What is signed for one domain does not count in
another.

`verify` prints the id of the key that has signed. `show` prints the id of an authority. The file can be larger than the
memory, because `sign` and `verify` read it in pieces.

## Letting Another Key Sign

A key that is kept in a safe place can let another one sign for it, here for 30 days:

```sh
hapteron keygen slh-dsa-sha2-128s root.key > root.authority
hapteron keygen ed25519 worker.key > worker.authority
hapteron grant example root.key worker.authority 30d worker.grant

hapteron sign example worker.key message message.proof --grant worker.grant
hapteron verify example root.authority message message.proof
```

The proof contains the grant, so whoever checks it needs only the authority of the root key. `verify` prints that the worker
has signed, and until when the grant counts.

A grant can end earlier:

```sh
hapteron revoke example root.key worker.grant worker.revoked
hapteron record example store worker.revoked                                 # wherever proofs are checked
hapteron verify example root.authority message message.proof --store store   # revoked
```

**A revocation only counts where it was recorded.** So `worker.revoked` has to be brought to everybody who checks proofs. It
does no harm if it arrives twice or late.

A key can also end all grants and streams that it has signed so far. Later grants have to say that they are newer, so the
root key needs a store of its own that remembers this:

```sh
hapteron revoke example root.key all root.revoked --store root.store
hapteron grant example root.key worker.authority 30d worker.grant --store root.store
```

Whoever checks proofs has to record `root.revoked` too. Otherwise the new grant does not count there. Single files that the
root key itself has signed go on to count.

This helps if other keys got lost. If somebody else has used the root key itself, it is not enough, because they may have
signed grants for later as well. Then nobody should trust `root.authority` any more.

## The Store

A store is a file that remembers grants and revocations. `record` adds some to it after it has checked them, and makes the
file if it does not exist.

| Command | What it does with `--store` |
|---|---|
| `verify`, `evidence` | Refuse what was revoked. Accept proofs that do not contain the grant, if it was recorded |
| `sign` | Refuse to use a grant that was revoked |
| `grant`, `revoke` | Know how often the key has ended everything. Record the new grant or revocation |

Without `--store`, nothing is known about revocations.

Several programs can use the same file at the same time, also those that use the library. What one of them writes counts in
the others a tenth of a second later. If the disk is full, a program goes on with what it knows, and writes it with the next
change. When `record` or `revoke` ends without an error, a revocation is on the disk. Grants that ended more than a day ago
are dropped from the file, and revocations stay for ever.

Whoever can write to the file can make programs forget a revocation, so protect it like the programs themselves.

## Keeping a Key in Another Process

`hapterond` runs until it is stopped, so the other commands belong in another terminal:

```sh
hapterond example ./sock release=my.key:message,checkpoint
```

```sh
hapteron keys ./sock
hapteron sign example ./sock#release message message.proof
hapteron stat ./sock      # how many signatures there were, what they cover, and what was refused
```

Only programs of the same user can connect to the socket. They have to send everything that they want to have signed, and
not just its hash, so a key can be limited to some kinds of statements, here to messages and checkpoints. Without a
limit, a key signs messages, checkpoints, invitations and the opening of streams, but no grants and no revocations. A
statement can have at most 16 MB.

Statements that wait at the same time share a signature. Some verifiers cannot check that, for example contracts on a chain.
A program can ask for signatures of its own instead: `Remote::alone` in Rust, and the same in the other languages. With
SLH-DSA, a signature takes a tenth of a second, so `hapterond` makes as many of them at the same time as there are
processors.

| What happens | What `hapterond` does |
|---|---|
| A program asks for a signature for another domain | It refuses. It works for the one that it was started with |
| It is started again | Programs connect again by themselves. If there is another key under the same name now, they do not use it |
| There are too many connections | It closes one more at once. The limit is 1,000, or `--connections NUMBER` before the domain. It is lower if the process cannot open so many files. `hapteron stat` shows it |
| A program stops in the middle of a request, or does not read its answers | It closes the connection after ten seconds. Between two requests, a program can wait as long as it likes |
| There is a file at the path of the socket | It takes the place of a socket that nobody uses any more. Anything else stays, and is an error |

## Key Files

`keygen` writes a text file that only this user can read. The programs refuse a key file that others can read. The private
key in it is not encrypted.

```text
# A private key for hapteron. Whoever has it can sign.
ed25519 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
```

Empty lines and lines that begin with `#` do not count. The first other line has the name of the algorithm, a space, and the
private key in hexadecimal digits:

| Name | Private key |
|---|---|
| `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | The seed of FIPS 204, 32 bytes |
| `slh-dsa-sha2-128s` | The private key of FIPS 205, 64 bytes |
| `ed25519` | The seed of RFC 8032, 32 bytes |
| `p-256` | The private number, 32 bytes, the highest byte first |

The library reads such a file with `open_key_file` in Rust, and with a function like `Key.open` in the other languages.

## All Commands

| Command | What it does |
|---|---|
| `hapteron keygen ALGORITHM KEYFILE` | Make a private key, and print its authority |
| `hapteron authority KEY` | Print the authority of a key |
| `hapteron authority all\|any\|NUMBER AUTHORITY…` | Combine several authorities: all of them have to sign, any of them, or at least so many |
| `hapteron sign DOMAIN KEY FILE PROOF` | Prove that a key authorised a file |
| `hapteron verify DOMAIN AUTHORITY FILE PROOF` | Check that, and print who signed |
| `hapteron evidence DOMAIN AUTHORITY FILE EVIDENCE` | Check that a file was a message of a stream |
| `hapteron grant DOMAIN KEY AUTHORITY UNTIL GRANT` | Let an authority sign for a key |
| `hapteron revoke DOMAIN KEY FILE REVOCATION` | End a grant, or the stream that a file begins with |
| `hapteron revoke DOMAIN KEY all REVOCATION` | End all grants and streams of a key so far |
| `hapteron record DOMAIN STORE FILE…` | Check grants and revocations, and remember them |
| `hapteron show FILE` | Print what an authority, a grant, a revocation or a stream contains |
| `hapteron keys SOCKET` | Print the keys that a `hapterond` keeps |
| `hapteron stat SOCKET` | Print its counters |
| `hapteron bench` | Measure: see below |
| `hapterond [--connections NUMBER] DOMAIN SOCKET NAME=KEYFILE[:KIND,KIND…]…` | Sign for other programs |

A `KEY` is a file, or `SOCKET#NAME` for a key in `hapterond`. An `AUTHORITY` is what `keygen` prints, or a file with it.
`UNTIL` is a time from now like `90m`, `12h` or `30d`, or a number of seconds since 1970. A `FILE` can be `-` for the standard
input. The exit code is 0 if everything is right. Errors say which file they are about.

## Performance Testing

```sh
hapteron bench signatures    # signing and checking with each algorithm
hapteron bench messages      # sending and reading one message, for each kind of stream
hapteron bench load          # how many signatures a stream needs at different rates, and how long a message waits for one
hapteron bench sharing       # threads that share one key
hapteron bench requests      # single requests, signed by a key that was allowed to sign for another one
hapteron bench               # all of them
```
