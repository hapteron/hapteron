# Building and Testing

Hapteron needs Rust 1.90 or later. The bindings also need a C++ compiler, Python 3, Go, Node, a JDK of version 22 or later,
and `rustup target add wasm32-wasip1`. The proofs need [Lean](https://lean-lang.org), whose tool `elan` picks the right
version.

```sh
cargo build --release
cargo test --release                             # Rust and the C interface
sh bindings/build.sh && sh bindings/test.sh      # the other languages, alone and with each other
(cd lean && lake build)                          # checks all proofs
```

`bindings/test.sh` also opens a page in a browser if the variable `CHROME` contains the path of Chrome or Chromium.

## Comparing the Implementation with the Rules

The rules in `lean/` and the implementation in `crates/core` have to give the same answers. `cargo test` asks the
implementation the questions in `crates/core/tests/questions.txt`. Each line starts with the answer of the rules, and this
asks them again:

```sh
cd lean
cut -d ' ' -f 2- ../crates/core/tests/questions.txt > questions
lake exe judge questions > answers
cut -d ' ' -f 1 ../crates/core/tests/questions.txt | cmp - answers
```

## Before You Send a Change

- `cargo fmt` and `cargo clippy --all-targets` have nothing to say.
- A change of the rules goes into `lean/` first, with its proof, and then into `crates/core`.
- `unsafe` is allowed only in `crates/ffi`. All other crates forbid it.
