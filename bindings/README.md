# Programming Guide

All languages use the same implementation, which is written in Rust. C++, Python, Java and Go call it through a C
interface. TypeScript uses this interface as well, compiled to WebAssembly. Rust uses the libraries in `crates/` directly.

| Language | Files | Oldest version | What an application has to bring along |
|---|---|---|---|
| Rust | `../crates` | Rust 1.90 | nothing |
| C and C++ | `c/hapteron.h`, `cpp/hapteron.hpp` | C++17 | the static or the shared library |
| Python | `python/hapteron.py` | Python 3.9 | the shared library |
| Java | `java/src/hapteron` | Java 22 | the shared library |
| Go | `go/` | Go 1.24, with cgo | nothing, because the static library becomes part of the program |
| TypeScript | `typescript/` | browsers with WebAssembly, Node 22.3, Bun | `hapteron.wasm` (890 KB, or 306 KB with gzip) |

What is in this folder needs no packages from anybody else.

```sh
sh build.sh     # builds the C library and the WebAssembly file
sh test.sh      # tests every language, runs the examples below, and connects every language with every other
```

Then a program in another folder is built like this, where `$H` is the folder of this repository:

| Language | How |
|---|---|
| Rust | In `Cargo.toml`: `hapteron = { path = "$H/crates/core" }`, and the same for `hapteron-engine` and `hapteron-awslc` |
| C and C++ | `c++ -std=c++17 -I $H/bindings/c -I $H/bindings/cpp main.cpp $H/bindings/lib/libhapteron_c.a`, on macOS with `-framework Security -framework CoreFoundation`, on Linux with `-lpthread -ldl`. For the shared library: `-L $H/bindings/lib -lhapteron_c -Wl,-rpath,$H/bindings/lib` |
| Python | `PYTHONPATH=$H/bindings/python python3 main.py` |
| Java | `javac -d classes $H/bindings/java/src/hapteron/*.java Main.java`, then `java --enable-native-access=ALL-UNNAMED -Dhapteron.library=$H/bindings/lib/libhapteron_c.so -cp classes Main`. On macOS, the name ends in `.dylib` |
| Go | In `go.mod`: `require hapteron v0.0.0` and `replace hapteron => $H/bindings/go`. The folder `go/lib` is made by `build.sh` |
| TypeScript | `npm install $H/bindings/typescript` |

## The Same in Every Language

| Name | What it is |
|---|---|
| `Place` | Where signatures count: a name, the algorithms that are allowed, the time, and what was granted and revoked |
| `Key` | A private key, in this process or in another one, `hapterond` |
| Signer | Anything that has an authority and makes proofs. A `Key` is a signer. So are several keys that sign together, a key that may only sign one kind of content, and a key that was allowed to sign for another one |
| Grant, revocation | One authority lets another one sign for it, or ends that again. Each of them is one byte string, to be stored and sent |
| `Source`, `Reader` | The two ends of a stream: one sends, the other receives |
| `Invitation`, `Answer` | The reader asks for a stream, and the source agrees. This is how both get a key that nobody else has |
| `Header` | What a frame is: its length, its type, and the stream that it belongs to |
| `Digester` | For a content that arrives in pieces, such as a large file |
| `Refused` | The only error for everything that is not accepted. It has a number for the [reason](#when-something-is-refused), and these numbers never change |

**The private key can be somewhere else.** If it is in a hardware module, in a key service or in a browser, write your own
signer: the library says what has to be signed (`Place.digest`, 32 bytes), and gets the signature back (`proof_of`). The
tests of every language contain an example. In Go, Java, Node and the browser, it uses the ML-DSA that they come with.

## Examples

All six examples do the same. The source sends 10,000 messages and signs only twice, once to open the stream and once at
the end. The reader makes sure that all of them are genuine. Then it takes the evidence for message 4,321, and with that,
others can check this message who were not there.

`test.sh` compiles and runs these examples, so they are always up to date.

### Rust

```rust
use hapteron::{Event, Expect, Id, Reader, Signer, Source, Terms, numbers::*};
use hapteron_engine::{Place, clock};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let modules = hapteron_awslc::modules();
    let domain = modules.domain(Id::Number(SHA_256), b"example")?;
    let place = Place::new(modules, domain);
    let key = hapteron_awslc::new_key(ML_DSA_65).ok_or("there is no such algorithm")?;

    let terms = Terms { window: 10_000, ..Terms::until(clock() + 3600, hapteron_awslc::random()) };
    let (mut source, first) = Source::open(&place.world(), &key, &terms, None)?;
    let mut reader = Reader::open(&place.world(), &Expect::of(key.authority()), &first)?;
    for i in 0..10_000 {
        let message = format!("message {i}");
        let mut frame = vec![0; message.len() + source.overhead()];
        source.data(message.as_bytes(), &mut frame)?;
        reader.take(&place.world(), &mut frame)?;
    }
    let batch = source.cut(true)?;
    let mut frame = source.checkpoint(&place.world(), &batch, &key.prove(&batch.statement())?)?;
    let Event::Checkpoint(claim) = reader.take(&place.world(), &mut frame)? else { return Err("no checkpoint".into()) };
    reader.settle(&place.world(), std::slice::from_ref(&claim))?;
    println!("{} proven", reader.proven());

    let evidence = claim.evidence(4321)?;
    println!("position {}", place.world().check_evidence(key.authority(), b"message 4321", &evidence)?.position);
    Ok(())
}
```

Rust has one more layer that the other languages do not have, `hapteron-engine`. Its `Publisher` and `Follower` sign and
check in other threads, and decide by themselves when to make a checkpoint.

### C++

```cpp
#include "hapteron.hpp"
#include <ctime>
#include <iostream>

int main() {
    hapteron::place place("example");
    auto key = hapteron::key::generate(HPT_ML_DSA_65);

    hapteron::terms terms;
    terms.window = 10000;
    terms.until = std::uint64_t(std::time(nullptr)) + 3600;
    hapteron::source source(place, key, terms);
    hapteron::expect expect;
    expect.author = key.authority();
    expect.keep = 1;
    hapteron::reader reader(place, expect, source.frame());
    for (int i = 0; i < 10000; i++) {
        auto frame = source.data("message " + std::to_string(i));
        reader.take(frame);
    }
    for (auto &frame : source.checkpoint(key, true)) reader.take(frame);
    reader.settle();
    std::cout << reader.proven() << " proven\n";

    auto evidence = reader.evidence(4321);
    std::cout << "position " << place.check_evidence(key.authority(), "message 4321", evidence).position << "\n";
}
```

### Python

```python
import time
from hapteron import ML_DSA_65, Key, Place, Reader, Source

place = Place("example")
key = Key.generate(ML_DSA_65)

source = Source(place, key, until=int(time.time()) + 3600, window=10_000)
reader = Reader(place, key.authority, source.frame, keep=1)
for i in range(10_000):
    reader.take(source.data(b"message %d" % i))
for frame in source.checkpoint(key, last=True):
    reader.take(frame)
reader.settle()
print(reader.proven, "proven")

evidence = reader.evidence(4321)
print("position", place.check_evidence(key.authority, b"message 4321", evidence).position)
```

### Java

```java
import java.time.Instant;
import hapteron.*;

class Example {
    public static void main(String[] args) {
        Place place = new Place("example");
        Key key = Key.generate(Algorithm.ML_DSA_65);

        Source source = new Source(place, key, Terms.until(Instant.now().plusSeconds(3600)).withWindow(10_000));
        Reader reader = new Reader(place, Expect.from(key.authority()).keeping(1), source.frame());
        for (int i = 0; i < 10_000; i++) reader.take(source.data(("message " + i).getBytes()));
        for (byte[] frame : source.checkpoint(key, true)) reader.take(frame);
        reader.settle();
        System.out.println(reader.proven() + " proven");

        byte[] evidence = reader.evidence(4321, null), message = "message 4321".getBytes();
        System.out.println("position " + place.checkEvidence(key.authority(), message, evidence).position());
    }
}
```

Run it with `--enable-native-access=ALL-UNNAMED`, and say where the shared library is, with `-Dhapteron.library=…` or with
the environment variable `HAPTERON_LIBRARY`.

### Go

```go
package main

import (
	"fmt"
	"log"
	"time"

	"hapteron"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	place := must(hapteron.NewPlace("example", hapteron.SHA256, ""))
	key := must(hapteron.GenerateKey(hapteron.MLDSA65))

	source := must(hapteron.Open(place, key, hapteron.Terms{Until: time.Now().Add(time.Hour), Window: 10_000}))
	reader := must(hapteron.Read(place, hapteron.Expect{Author: key.Authority(), Window: 10_000, Keep: 1}, source.Frame))
	for i := range 10_000 {
		must(reader.Take(must(source.Data(nil, fmt.Append(nil, "message ", i)))))
	}
	for _, frame := range must(source.Checkpoint(key, true)) {
		must(reader.Take(frame))
	}
	if err := reader.Settle(); err != nil {
		log.Fatal(err)
	}
	fmt.Println(reader.Proven(), "proven")

	evidence := must(reader.Evidence(4321, nil))
	fmt.Println("position", must(place.CheckEvidence(key.Authority(), []byte("message 4321"), evidence)).Position)
}
```

### TypeScript

```ts
import { Algorithm, Key, load, Place, Reader, Source } from "hapteron";

await load();
const place = new Place("example");
const key = Key.generate(Algorithm.ML_DSA_65);

const until = new Date(Date.now() + 3_600_000);
const source = await Source.open(place, key, { until, window: 10_000 });
const reader = new Reader(place, { author: key.authority, keep: 1 }, source.frame);
for (let i = 0; i < 10_000; i++) reader.take(source.data(`message ${i}`));
for (const frame of await source.checkpoint(key, true)) reader.take(frame);
reader.settle();
console.log(`${reader.proven} proven`);

const evidence = reader.evidence(4321n);
console.log(`position ${place.checkEvidence(key.authority, "message 4321", evidence).position}`);
```

WebAssembly has no files, so what was granted and revoked is only kept in memory. After a restart, the application has to
give the revocations to the `Place` again. In Node, `hapteron/remote` connects to `hapterond`, and then the private key
never gets into the JavaScript process.

## More Examples

These are in Python. The other languages have the same functions.

### One Signature

```python
from hapteron import MESSAGE, ML_DSA_65, Key, Place, Reason, Refused

place = Place("example")
key = Key.generate(ML_DSA_65)
proof = key.prove(place, MESSAGE, b"hello")

place.verify(key.authority, MESSAGE, b"hello", proof)
try:
    place.verify(key.authority, MESSAGE, b"goodbye", proof)
except Refused as e:
    assert e.code == Reason.BAD_SIGNATURE
    print("valid")
```

A key that has to stay is in a file from `hapteron keygen`: `Key.open("main.key")`. Or it is in
[`hapterond`](../crates/cli/README.md): `Key.remote("/run/keys", "main")`.

### A Grant, and Its End

The root lets another key sign for it, but only messages, and only for an hour. So the root itself is needed rarely, and can
be kept somewhere else.

```python
from hapteron import MESSAGE, ML_DSA_65, Granted, Key, Limited, Place, Reason, Refused, grant, revocation

office, verifier = Place("example"), Place("example")
root, helper = Key.generate(ML_DSA_65), Key.generate(ML_DSA_65)

limited = Limited(office, MESSAGE, helper)
allowed = grant(office, root, limited.authority, office.time - 300, office.time + 3600)
signer = Granted(allowed, limited)
proof = signer.prove(office, MESSAGE, b"hello")
verifier.verify(root.authority, MESSAGE, b"hello", proof)

ended = revocation(office, root, allowed)
verifier.revoke(ended)  # every place that checks needs this
try:
    verifier.verify(root.authority, MESSAGE, b"hello", proof)
except Refused as e:
    assert e.code == Reason.REVOKED
    print("valid")
```

`place.record(allowed)` remembers a grant. Then `Granted(allowed, limited, recorded=True)` makes proofs that do not contain
the grant, which are 5 KB shorter here. `place.verify_digest` also says which keys have signed, and until when the grants
in the proof count.

### An Encrypted Stream

```python
from hapteron import ANY, ML_DSA_65, Answer, Invitation, Key, Place, Reader, Source

here, there = Place("example"), Place("example")
me, author = Key.generate(ML_DSA_65), Key.generate(ML_DSA_65)

invitation = Invitation(here, me)  # the reader asks, and sends invitation.frame

answer = Answer(there, invitation.frame)
assert answer.reader == me.authority  # the source looks who asks
source = Source(there, author, there.time + 3600, order=ANY, window=0, answer=answer)
frames = [source.data(b"message %d" % i) for i in range(3)] + [source.end()]

reader = Reader(here, author.authority, source.frame, me=me.authority, invitation=invitation)
events = [reader.take(f) for f in reversed(frames)]  # these may change places on their way
assert reader.encrypted and reader.ended
print("valid" if events[1].message == b"message 2" else "wrong")
```

### Frames over a Connection

Every frame begins with its length, so nothing has to be put between them. Set a limit, because anybody can claim a large
length.

```python
import socket
from hapteron import ML_DSA_65, Header, Key, Place, Reader, Source


def frames(connection, most=1 << 20):
    waiting = bytearray()
    while piece := connection.recv(65536):
        waiting += piece
        while (head := Header.read(waiting)) and head.length <= len(waiting):
            yield bytes(waiting[: head.length])
            del waiting[: head.length]
        if head and head.length > most:
            raise ValueError("this frame is too long")


place, key = Place("example"), Key.generate(ML_DSA_65)
a, b = socket.socketpair()
source = Source(place, key, place.time + 3600)
a.sendall(b"".join([source.frame, source.data(b"one"), source.data(b"two"), *source.checkpoint(key, last=True)]))
a.close()

arriving = frames(b)
reader = Reader(place, key.authority, next(arriving))
for frame in arriving:
    reader.take(frame)
reader.settle()
print("valid" if reader.proven == 2 and reader.ended else "wrong")
```

## What an Application Has to Take Care Of

**Clocks.** All times are seconds since 1970, and the first and the last second are included. Each place uses its own clock,
and clocks differ. So let a grant begin some minutes ago. An invitation counts for ten minutes if nothing else is said. To
check old evidence after its stream has ended, use a place whose time is set to when the evidence is known to have existed.

**Revocations.** They count only at the places that have got them. A place with a store keeps them in a file, and several
programs can use the same one: what one of them writes, the others know a tenth of a second later. Without a store, the
application has to give them to its place at each start. If the author ends everything (`revocation_of_all`), its own place
needs that too, and needs a store. Otherwise it goes on to make grants and streams from before the revocation, and all others
refuse them with reason 33. Single messages that the key signed go on to count, and whoever has stolen the key
may have signed grants for later as well. So if the key itself was stolen, stop trusting its authority.

**Strangers.** Anybody can make a grant with a key of their own, and revoke it. Both are genuine, and a store keeps what it is
given: a grant until it ends, a revocation for good. So a service that takes them from strangers has to look at the grantor
(`Grant.read`) or the author (`revocation_author`) before it calls `record` or `revoke`.

**Restarts.** A stream ends with the program that sends it or reads it, because neither side can be saved. A program that
goes on with the same file or the same receiver opens a new stream, and three things are up to it:

- The messages after the last checkpoint cannot be proven any more. They have to be sent again in the new stream.
- The label of the new stream should name the one before, and how many of its messages were proven. Otherwise nobody
  notices when the end of the old one is cut off, or when a whole stream is missing.
- The state of the newest stream should also be kept somewhere else, because nothing in a file shows that its end is
  missing.

The [sample `log`](../crates/samples/README.md) does all of this.

**Messages in any order.** With UDP or multicast, use `ANY`. A reader with a key remembers which of the last 1,024
positions it has read. A message that comes later than that is refused with reason 48. If everybody can read the stream, each
message needs the checkpoint that covers it, and refers only to that one. With ML-DSA-65, the opening of a stream and each
checkpoint have about 3.4 KB. Most networks cut that into three packets, and if one of them is lost, all of it is. So send
them several times: a second copy of a checkpoint is refused with reason 42, and changes nothing. A message that arrives
before its checkpoint is refused with reason 45 and can be tried again. A reader keeps the newest eight checkpoints.

**Checkpoints that get lost.** In a stream in order, one checkpoint may be missing or damaged: the next one proves its
messages too. If two in a row are missing, nothing more is proven in this stream, and it takes a new one.

## When Something Is Refused

| Number | Name | When it comes | What to do |
|---|---|---|---|
| 1 | `MALFORMED` | The bytes were cut off or changed, or are something else | Drop them. If this happens to genuine frames, look at how they are taken out of the connection |
| 2 | `TOO_LONG` | A part has 16 MB or more, a frame has 4 GB or more, or a list has more than 255 members | Make it smaller |
| 3 | `TOO_DEEP` | Grants, groups and restrictions are nested in more than 16 levels | Use fewer levels |
| 4 | `UNKNOWN_MODULE` | The place does not have this algorithm, or it was excluded | Use the same algorithms on both sides |
| 5 | `WRONG_FORM` | A group that needs none of its members, or more than it has | Correct the number |
| 6 | `BAD_KEY` | The private key does not fit to the algorithm | For a file from `hapteron keygen`, use `Key.open` |
| 10 | `BAD_SIGNATURE` | Forged, or made for something else: another content, another kind of statement, another domain, or other times in a grant | Compare these on both sides |
| 12 | `NOT_ALLOWED` | The key may not sign this kind of statement, or not this content, or not now | Use another signer |
| 13 | `TOO_FEW` | Not enough members of a group have signed | Get more proofs |
| 14 | `NOT_IN_LIST` | The statement is not covered by the signature, or the message not by its checkpoint | Drop it |
| 15 | `UNKNOWN_AUTHORITY` | An authority was only named by its hash, or `hapterond` has no key with this name | Let the source introduce its author |
| 20 | `NOT_DIRECT` | A revocation, or a grant to be recorded, was signed by a key that has only a grant itself | The authority itself has to sign it |
| 21 | `NOT_NOW` | A grant, a stream or an invitation has not begun or has ended. Or its end was in the past when it was made | Compare the clocks and the times |
| 22 | `REVOKED` | The grant or the stream was revoked | Get a new one |
| 23 | `NOT_RECORDED` | A short proof, but this place has not recorded the grant | Send the grant, and record it |
| 30 | `OTHER_AUTHOR` | The stream comes from somebody else than expected, or somebody tries to revoke what another one signed | Check the authority |
| 31 | `OTHER_READER` | The stream is meant for another reader | Name the authority of this reader as `me` |
| 32 | `OTHER_INVITATION` | The stream does not answer this invitation, or it answers one and none was given | Give the reader the invitation that it sent |
| 33 | `OLD_EPOCH` | The author has ended everything that it signed before | If this happens to new grants, the place of the author has not got its own revocation |
| 34 | `OTHER_STREAM` | The frame belongs to another stream | Choose the reader with `Header.stream` |
| 35 | `NO_KEY` | The stream has a key, and this reader does not | Only who sent the invitation can read this |
| 36 | `ANONYMOUS` | The invitation asks for encryption, but does not say who asks | Name a signer in the invitation |
| 37 | `WINDOW_TOO_LARGE` | More messages may wait for a checkpoint than this reader allows | Allow more, or let the source use a smaller window |
| 38 | `NOT_THIS_KIND` | This function is for another kind of stream, for example `data` instead of `add` | See the [four kinds of streams](../crates/core/README.md#four-kinds-of-streams) |
| 39 | `NEW_EPOCH` | The author has ended everything once more, and this place has not heard of it | Give the revocation to this place |
| 40 | `BAD_TAG` | The message was changed on its way, or was forged | Drop it |
| 41 | `OUT_OF_ORDER` | A message before this one is missing | Open a new stream, or use `ANY` |
| 42 | `REPEATED` | The message or the checkpoint was read already | Nothing |
| 43 | `ENDED` | The source said that nothing follows | Nothing |
| 44 | `OTHER_HISTORY` | The checkpoint does not fit to the messages that arrived: one of them was changed, or two checkpoints in a row are missing | Messages from `proven` on do not count. Open a new stream |
| 45 | `NO_CHECKPOINT` | The checkpoint that covers this message has not arrived, or was not settled. For evidence: it was not kept | Try again after the next checkpoint. For evidence, keep more checkpoints |
| 46 | `CHECKPOINT_DUE` | As many messages as the window allows wait for a checkpoint | Make one |
| 47 | `NOTHING_NEW` | There is nothing to sign | Nothing |
| 48 | `TOO_LATE` | The message is more than 1,024 positions behind, or older than the eight checkpoints that are kept | Treat it as lost |
| 50 | `NOT_SIGNED` | The signer did not sign | Try again |
| 51 | `NO_SPACE` | The buffer is too small | Add `overhead` to the length of the message |
| 52 | `BUSY` | Too much waits for signatures, or the last checkpoint waits for its proof | Wait, or put it back |
| 53 | `GONE` | `hapterond` is not running, or has ended before it answered | Try again. It connects again by itself |
| 54 | `OTHER_PLACE` | `hapterond` or a shared key works for another domain | Use the same name for both |
| 55 | `OTHER_KEY` | There is another key under this name in `hapterond` now, or a grant is for another key | Open the key again, and tell the new authority to those who check |
| 1000 | `UNEXPECTED` | A mistake in the library | Please report it |
| 1001 | `FILE` | A file or a socket cannot be used | Look at the path and the permissions |
| 1002 | `ARGUMENT` | An argument is missing or wrong, for example a time before 1970, or an answer that was used already | Correct the program |

## Adding a Signature Algorithm

In every language, an application can add a function that checks signatures. It gets the public key, a digest of 32 bytes
and the signature, and says whether the signature is right. The signing itself happens outside of the library. From then
on, the algorithm works like those that are included: for keys that sign together, for grants, and for streams.

This example adds P-384, which comes with Node:

```ts
import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { authorityOf, Kind, load, Place, proofOf } from "hapteron";

await load();
const P384 = -70999; // a number of your choice, below -65536

const place = new Place("example").withSignature(P384, (publicKey, digest, signature) => {
  const key = createPublicKey({ key: Buffer.from(publicKey), type: "spki", format: "der" });
  return verify("sha384", digest, key, signature);
});

const keys = generateKeyPairSync("ec", { namedCurve: "P-384" });
const authority = authorityOf(P384, keys.publicKey.export({ type: "spki", format: "der" }));
const proof = proofOf(sign("sha384", place.digest(Kind.MESSAGE, "hello"), keys.privateKey));
place.verify(authority, Kind.MESSAGE, "hello", proof);
console.log("valid");
```

| Language | How to add it |
|---|---|
| Rust | `modules.with_key(Id::Number(-70999), MyScheme)` |
| C and C++ | `hpt_place_with_signature`, `place.with_signature` |
| Python | `place.with_signature` |
| Java | `place.withSignature` |
| Go | `place.WithSignature` |
| TypeScript | `place.withSignature`. The function has to answer at once, it cannot be asynchronous |

If the function throws an exception, the signature counts as wrong. The tests of every language contain an example.

## Speed

For messages of 100 bytes. The first column is the time for both sides together. All numbers come from the same machine
and are meant for comparing the languages. [Measure](../crates/cli/README.md#performance-testing) on your own machine
before you plan with them.

| | Write and read an encrypted message | Sign with ML-DSA-65 | Check a signature |
|---|---|---|---|
| Rust | 0.19 µs | 60 µs | 21 µs |
| C++ | 0.23 µs | the same | the same |
| Java, without copies and with memory outside of the heap | 0.24 µs | the same | the same |
| Go | 0.32 µs | the same | the same |
| Python | 2.5 µs | the same | the same |
| TypeScript, as WebAssembly in Node | 1.3 µs | about 600 µs | about 130 µs |

The encryption is AES-256-GCM, except for TypeScript, where it is ChaCha20-Poly1305. WebAssembly has no instructions for
AES, so AES-256-GCM takes 4.2 µs there. This is also why a reader in TypeScript offers ChaCha20-Poly1305 first.

## What Was Tested and What Was Not

- All tests ran on ARM64 with macOS and Linux, the latter in containers with Debian 13 and Alpine 3.24. On x86_64, only
  those of Rust and of the C interface ran, under emulation. On Windows, they did not run at all.
- A library that was built on Linux needs a glibc that is not older than the one on the machine that built it, which is
  2.38 for Debian 13. For older systems, build it on one of them. Alpine has musl instead of glibc and needs a build of
  its own, and `libgcc` where it runs. There, a thread has a stack of 128 KB if nothing else is said, and signing with
  ML-DSA-87 needs 114 KB of it, ML-DSA-65 78 KB.
- The tests also ran with the oldest versions: Rust 1.90, Python 3.9, Go 1.24, Java 22 and Node 22.3. Java 22 and Node 22.3
  have no ML-DSA of their own, so there the signer outside of the library used Ed25519. For C++, a newer compiler was told to
  use C++17.
- The only browsers were Chrome and Chromium. Bun only ran the speed test, and Deno was not tried.
- `Key.remote` needs Unix sockets and does not work on Windows.
- None of the packages has been published on crates.io, PyPI, Maven Central or npm. The Go module is called `hapteron` for
  now, and gets the address of this repository when it is published.
