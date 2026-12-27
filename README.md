# Hapteron

Post-quantum authentication for messages, over any transport. One signature covers many messages, and each of them can
still be proven on its own. Libraries for Rust, C, C++, Python, Java, Go and TypeScript are available in this
repository, and all of them can exchange messages with each other. Streams of messages can be encrypted, and their
checkpoints let the receiver prove to others later what was sent. The author can be one key, several keys that sign
together, or a key that was allowed to sign for another one, and what was allowed can be revoked.

Low overhead is the key focus. An ML-DSA-65 signature has 3,309 bytes, 52 times as many as one with P-256, so a system
that signs every message cannot simply switch to it. With Hapteron, a message has 40 additional bytes if the two sides
share a key, and about 27 if everybody can check it and one signature covers 1,000 messages. A larger signature
algorithm hardly changes these numbers.

Hapteron only handles bytes. It does not know what a message means, opens no network connections, and makes no
assumptions about the applications on top of it. Algorithms are modules: ML-DSA, SLH-DSA, ML-KEM, X-Wing, Ed25519, P-256
and others are included, and applications can [add their own](bindings/README.md#adding-a-signature-algorithm).

The rules that decide what counts as proven are written in [Lean](lean/README.md), together with proofs about them. The
implementation in Rust has to give the same answers as these rules.

Hapteron has not been released yet. No third party has audited it, and the protocol may change before the first release.

A hapteron is the part of a seaweed that holds it to the rock.

### How do I use Hapteron?

1. [Programming Guide for Rust, C++, Python, Java, Go and TypeScript](bindings/README.md)
1. [Adding a Signature Algorithm](bindings/README.md#adding-a-signature-algorithm)
1. [Command Line Tool and Signing Process](crates/cli/README.md)
1. [Samples for TCP, UDP and Log Files](crates/samples/README.md)

### How does Hapteron work?

1. [Design Overview](crates/core/README.md)
1. [What Is Guaranteed and What Is Not](crates/core/README.md#what-is-guaranteed)
1. [Rules and Proofs in Lean](lean/README.md)

### How do I hack on Hapteron?

1. [Building and Testing](CONTRIBUTING.md)
1. [Comparing the Implementation with the Rules](CONTRIBUTING.md#comparing-the-implementation-with-the-rules)
1. [Performance Testing](crates/cli/README.md#performance-testing)

## License

Licensed under either the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT), at your option.
