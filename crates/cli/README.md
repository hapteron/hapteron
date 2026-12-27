# Command Line Tool and Signing Process

`hapteron` makes keys and proofs, checks them, and measures how fast everything is. `hapterond` keeps private keys in a
process of its own and signs for other programs. Without arguments, both explain how to use them.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
```

## Signing a file

```sh
hapteron keygen ml-dsa-65 my.key > my.authority       # makes a private key and prints the public side of it
echo "hello" > message
hapteron sign example my.key message message.proof    # proves that my.key authorised this file
hapteron verify example my.authority message message.proof
hapteron show my.authority
```

`example` is the domain, a name for the place where the proof counts. What is signed for one domain does not count in
another.

## Keeping a key in another process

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
limit, a key signs messages, checkpoints, invitations and the opening of streams, but no grants and no revocations.
Statements that wait at the same time share a signature.

## Performance Testing

```sh
hapteron bench signatures    # signing and checking with each algorithm
hapteron bench messages      # sending and reading one message, for each kind of stream
hapteron bench load          # how many signatures a stream needs at different rates, and how long a message waits for one
hapteron bench sharing       # threads that share one key
hapteron bench requests      # single requests, signed by a key that was allowed to sign for another one
hapteron bench               # all of them
```
