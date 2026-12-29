//! Keeps private keys in a process of its own and signs for others over a local socket.

use std::{env, process::ExitCode, thread};

use hapteron::{Kind, numbers::SLH_DSA_SHA2_128S};
use hapteron_cli::{Failure, KINDS, domain, hex, read_key};
use hapteron_engine::{Counters, Served, Server, Watched};

const USAGE: &str = "\
hapterond [--connections NUMBER] DOMAIN SOCKET NAME=KEYFILE[:KIND,KIND…]…

Signs statements of DOMAIN for programs of the same user that connect to SOCKET. Clients say what they want to have
signed and not just its hash, so the kinds can be limited: grant, revoke, revoke-all, message, invite, open, checkpoint.
Without kinds, a key signs message, invite, open and checkpoint. Statements that wait at the same time share a signature.

At most NUMBER connections are open at the same time. The default is 1000.";

/// How many statements may wait for one key.
const MOST: usize = 100_000;

/// How many threads sign with one key. For a fast algorithm, one is enough: while it signs, the next list fills up.
fn threads(algorithm: i32) -> usize {
    if algorithm == SLH_DSA_SHA2_128S { thread::available_parallelism().map_or(1, usize::from) } else { 1 }
}

fn served(argument: &str, counters: &Counters) -> Result<Served, Failure> {
    let (name, rest) = argument.split_once('=').ok_or(USAGE)?;
    let (path, kinds) = rest.split_once(':').unwrap_or((rest, "message,invite,open,checkpoint"));
    let find = |k: &str| {
        let known = KINDS.iter().find(|(n, kind)| *n == k && *kind != Kind::List);
        known.map(|(_, kind)| *kind).ok_or_else(|| format!("{argument}: there is no kind {k}"))
    };
    let kinds = kinds.split(',').map(find).collect::<Result<Vec<_>, _>>()?;
    if name.is_empty() || name.len() > 255 {
        return Err(USAGE.into());
    }
    let (algorithm, key) = read_key(path)?;
    let signer = Watched::new(key, counters, &format!("signatures with {name}"));
    Ok(Served { name: name.into(), signer: Box::new(signer), kinds, threads: threads(algorithm) })
}

fn run(a: &[&str]) -> Result<(), Failure> {
    let (connections, a) = match a {
        ["--connections", n, a @ ..] => (n.parse().map_err(|_| format!("{n} is not a number"))?, a),
        a => (1000, a),
    };
    let [place, socket, keys @ ..] = a else { return Err(USAGE.into()) };
    if keys.is_empty() {
        return Err(USAGE.into());
    }
    let counters = Counters::new();
    let keys = keys.iter().map(|k| served(k, &counters)).collect::<Result<Vec<_>, _>>()?;
    let listener = Server::bind(socket)?;
    keys.iter().for_each(|k| println!("{} {}", k.name, hex(k.signer.authority())));
    println!("listening on {socket}");
    Server::new(&domain(place), keys, MOST, counters).with_connections(connections).serve(&listener)
}

fn main() -> ExitCode {
    let a: Vec<String> = env::args().skip(1).collect();
    match run(&a.iter().map(|s| &s[..]).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
