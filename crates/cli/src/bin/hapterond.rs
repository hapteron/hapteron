//! Keeps private keys in a process of its own and signs for others over a local socket.

use std::{env, path::Path, process::ExitCode};

use hapteron::Kind;
use hapteron_cli::{Failure, KINDS, domain, hex, read_key};
use hapteron_engine::{Counters, Served, Server, Watched};

const USAGE: &str = "\
hapterond DOMAIN SOCKET NAME=KEYFILE[:KIND,KIND…]…

Signs statements of DOMAIN for programs of the same user that connect to SOCKET. Clients say what they want to have
signed and not just its hash, so the kinds can be limited: grant, revoke, revoke-all, message, invite, open, checkpoint.
Without kinds, a key signs message, invite, open and checkpoint. Statements that wait at the same time share a signature.";

/// How many statements may wait for one key.
const MOST: usize = 100_000;

fn served(argument: &str, counters: &Counters) -> Result<Served, Failure> {
    let (name, rest) = argument.split_once('=').ok_or(USAGE)?;
    let (path, kinds) = rest.split_once(':').unwrap_or((rest, "message,invite,open,checkpoint"));
    let find = |k: &str| KINDS.iter().find(|(n, kind)| *n == k && *kind != Kind::List).map(|(_, kind)| *kind);
    let kinds = kinds.split(',').map(find).collect::<Option<Vec<_>>>().ok_or("there is no such kind")?;
    if name.is_empty() || name.len() > 255 {
        return Err(USAGE.into());
    }
    let signer = Watched::new(read_key(Path::new(path))?, counters, &format!("signatures with {name}"));
    Ok(Served { name: name.into(), signer: Box::new(signer), kinds })
}

fn run(a: &[String]) -> Result<(), Failure> {
    let [place, socket, keys @ ..] = a else { return Err(USAGE.into()) };
    if keys.is_empty() {
        return Err(USAGE.into());
    }
    let counters = Counters::new();
    let keys = keys.iter().map(|k| served(k, &counters)).collect::<Result<Vec<_>, _>>()?;
    for k in &keys {
        println!("{} {}", k.name, hex(k.signer.authority()));
    }
    let server = Server::new(&domain(place), keys, MOST, counters);
    let listener = Server::bind(socket)?;
    println!("listening on {socket}");
    Ok(server.serve(&listener)?)
}

fn main() -> ExitCode {
    match run(&env::args().skip(1).collect::<Vec<_>>()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
