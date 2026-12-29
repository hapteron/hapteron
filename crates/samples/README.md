# Samples

| Sample | What it shows |
|---|---|
| `tcp` | A reader asks for a stream and gets a million encrypted messages. Each side signs only once. Then the same without Hapteron, to compare |
| `udp` | Messages get lost, arrive twice or in another order, and somebody else sends datagrams as well. The reader accepts every genuine message once, and nothing else |
| `log` | A log that anybody can check, and that nobody can change later without being noticed. Its writer can stop at any time and go on later |

```sh
cargo run --release --bin tcp
cargo run --release --bin udp
```

## A Log

`log` reads the lines of a log from its standard input, and adds them to a file. The key comes from `hapteron keygen`:

```sh
cargo build --release
target/release/hapteron keygen ml-dsa-65 log.key > log.authority
seq 1000 | target/release/log write my.log log.key
seq 1001 1500 | target/release/log write my.log log.key      # goes on with the same file
target/release/log check my.log "$(cat log.authority)" | tail -n 1
```

One line can be proven without the rest of the log. The first line has the number 0:

```sh
target/release/log prove my.log "$(cat log.authority)" 41      # writes my.log.41
printf 42 > line
target/release/hapteron evidence log log.authority line my.log.41
```

A stream ends with the program that writes it, because its state is only in memory. So each time, `write` begins a new stream
in the same file. Every program that keeps streams for longer than it runs has to think of three things:

- **What came before.** The label of each stream names the one before it, and says how many messages of that one were proven.
  `check` compares this with what it has read. So it notices when a stream is missing, or the end of one that has a
  successor.
- **What was not proven yet.** If the writer was stopped, no checkpoint will ever cover the messages after the last one. The
  next writer adds them to its own stream before anything new. It takes them from the file as they are, so only the writer
  may be able to change the file.
- **Where the log ends.** Nothing in the file can show that the last stream is missing, or the end of it. So `write` prints
  a name for the end. Keep it somewhere else, and give it to `check` later:

```sh
target/release/log check my.log "$(cat log.authority)" END > lines      # fails if the log does not contain this end
```
