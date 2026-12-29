# Rules and Proofs

The rules of Hapteron are functions in Lean. The theorems say what follows from them. They assume nothing about signature
algorithms or hash functions: where a result depends on one, the theorem names the forged signature or the two inputs with
the same hash that an attacker would need.

```sh
lake build            # checks all proofs, and prints the axioms behind the main results
lake exe judge FILE   # answers questions with the functions that the theorems are about
```

| File | What it is about | Main results |
|---|---|---|
| `Bytes` | Byte strings and numbers | |
| `Tree` | One hash for a whole list | `opens_sound`, `opens_complete`, `Tree.root_inj` |
| `Authority` | Who can authorise something | `Authority.encode_inj`, `Authority.decode_encode` |
| `Verify` | Did this authority authorise this message? | |
| `Meaning` | What is accepted is real, or something is broken | `sound` |
| `Complete` | What is real can be proven | `complete` |
| `Isolation` | What stays safe when an algorithm breaks | `no_impersonation`, `both_need_one`, `either_needs_both` |
| `Modules` | Adding and retiring algorithms | `verify_agree`, `verify_set`, `retired` |
| `Statements` | What is signed cannot be read as something else | `Domain.kinds_apart`, `Domain.domains_apart` |
| `Registry` | Recording and revoking grants | `recorded_was_given`, `refused_after_revoke`, `refused_after_revokeAll` |
| `Signers` | Who signed | `signers_signed`, `somebody_signed` |
| `Standard` | The usual algorithms, restrictions and lists | `beginsWith_sound`, `every_listed`, `only_listed` |
| `Stream` | Streams, checkpoints and evidence | `one_history`, `evidence_sound`, `Reader.one_missing` |
| `Wire` | Every byte of a proof | `judge_sound` |
| `Frames` | Every byte of a frame, and what a reader does with it | `Followed.at_most_once`, `Following.ends_with_grant` |
| `Digests` | Hash functions that run, for comparisons | |

[`Audit.lean`](Audit.lean) lists the main results. [`Judge.lean`](Judge.lean) is the program that answers questions, and
[`cargo test`](../crates/core/tests/lean.rs) asks the implementation in Rust the same ones.
