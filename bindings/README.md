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
| TypeScript | `typescript/` | browsers with WebAssembly, Node 22.3, Bun | `hapteron.wasm` (794 KB, or 270 KB with gzip) |

What is in this folder needs no packages from anybody else.

```sh
sh build.sh     # builds the C library and the WebAssembly file
sh test.sh      # tests every language, runs the examples below, and connects every language with every other
```

## The Same in Every Language

| Name | What it is |
|---|---|
| `Place` | Where signatures count: a name, the algorithms that are allowed, the time, and what was granted and revoked |
| `Key` | A private key, in this process or in another one, `hapterond` |
| Signer | Anything that has an authority and makes proofs. A `Key` is a signer. So are several keys that sign together, a key that may only sign one kind of content, and a key that was allowed to sign for another one |
| `Source`, `Reader` | The two ends of a stream: one sends, the other receives |
| `Invitation`, `Answer` | The reader asks for a stream, and the source agrees. This is how both get a key that nobody else has |
| `Refused` | The only error for everything that is not accepted. It has a number for the reason, and these numbers never change |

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
    let (mut source, first) = Source::open(&place.domain, &key, &terms, None)?;
    let mut reader = Reader::open(&place.world(), &Expect::of(key.authority()), &first)?;
    for i in 0..10_000 {
        let message = format!("message {i}");
        let mut frame = vec![0; message.len() + source.overhead()];
        source.data(message.as_bytes(), &mut frame)?;
        reader.take(&place.world(), &mut frame)?;
    }
    let batch = source.cut(true)?;
    let mut frame = source.checkpoint(&batch, &key.prove(&batch.statement())?)?;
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
tell it to the `Place` again. In Node, `hapteron/remote` connects to `hapterond`, and then the private key never gets into
the JavaScript process.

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
| Rust | 0.19 µs | 59 µs | 21 µs |
| C++ | 0.27 µs | the same | the same |
| Java, without copies and with memory outside of the heap | 0.27 µs | the same | the same |
| Go | 0.37 µs | the same | the same |
| Python | 2.9 µs | the same | the same |
| TypeScript, as WebAssembly in Node | 1.3 µs | about 600 µs | about 130 µs |

The encryption is AES-256-GCM, except for TypeScript, where it is ChaCha20-Poly1305. WebAssembly has no instructions for
AES, so AES-256-GCM takes 4.3 µs there. This is also why a reader in TypeScript offers ChaCha20-Poly1305 first.

## What Was Tested and What Was Not

- All tests ran on ARM64 with macOS and Linux, the latter in containers with Debian 13 and Alpine 3.24. On x86_64, they
  only ran under emulation. On Windows, they did not run at all.
- A library that was built on Linux needs a glibc that is not older than the one on the machine that built it, which is
  2.38 for Debian 13. For older systems, build it on one of them. Alpine has musl instead of glibc and needs a build of
  its own, and `libgcc` where it runs.
- Of the oldest versions, Python 3.9 and Go 1.24 ran the tests. For Java 22 and C++17, the code was compiled for that
  version and ran with newer ones.
- The only browsers were Chrome and Chromium. Bun only ran the speed test, and Deno was not tried.
- `Key.remote` needs Unix sockets and does not work on Windows.
- None of the packages has been published on crates.io, PyPI, Maven Central or npm. The Go module is called `hapteron` for
  now, and gets the address of this repository when it is published.
