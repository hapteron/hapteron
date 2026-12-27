# Samples

| Sample | What it shows |
|---|---|
| `tcp` | A reader asks for a stream and gets a million encrypted messages. Each side signs only once. Then the same without Hapteron, to compare |
| `udp` | Messages get lost, arrive twice or in another order, and somebody else sends datagrams as well. The reader accepts every genuine message once, and nothing else |
| `log` | A log that anybody can check, and that nobody can change later without being noticed |

```sh
cargo run --release --bin tcp
cargo run --release --bin udp
```

`log` reads the lines of a log from its standard input. It makes a new key for each log and prints its public side:

```sh
cargo build --release
seq 1000 | target/release/log write my.log > my.authority
target/release/log check my.log "$(cat my.authority)" | tail -n 1
```

One line can be proven without the rest of the log. The first line has the number 0:

```sh
target/release/log prove my.log "$(cat my.authority)" 41      # writes my.log.41
printf 42 > line
target/release/hapteron evidence log my.authority line my.log.41
```
