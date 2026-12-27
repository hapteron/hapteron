"""Every language with every other: one writes a stream, another one reads it, and a third one checks the evidence.

python3 interop.py NAME=COMMAND NAME=COMMAND …, where each command starts the peer program of a language.
"""

import itertools
import shlex
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

EVERY, ANY = 0, 1
STREAMS = {
    "for everybody, in order": (EVERY, 0, 40),
    "for everybody, any order": (ANY, 0, 40),
    "encrypted, in order, with checkpoints": (EVERY, 3, 40),
    "encrypted, any order": (ANY, 24, 0),
    "tags only, in order": (EVERY, -70140, 0),
}


def start(command, *arguments):
    line = shlex.split(command) + [str(a) for a in arguments]
    return subprocess.Popen(line, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def finish(process, text):
    out, errors = process.communicate(text, timeout=120)
    if process.returncode:
        raise RuntimeError(errors.strip()[-500:] or f"exit {process.returncode}")
    return out


def stream(writer, reader, terms):
    order, seal, window = terms
    r = start(reader, "read", *terms)
    invitation = r.stdout.readline()
    written = finish(start(writer, "write", *terms), invitation)
    said, evidence = finish(r, written + "\n").splitlines()
    proven = 100 if window and order == EVERY else 0
    if said != f"100 messages, {proven} proven, label peer":
        raise RuntimeError(said)
    return written.splitlines()[0], evidence


def main():
    peers = dict(a.split("=", 1) for a in sys.argv[1:])
    began, evidence, failures = time.time(), [], []

    def attempt(what, *arguments):
        try:
            return arguments[0](*arguments[1:])
        except Exception as e:
            failures.append(f"{what}: {e}")

    def one(case):
        (w, r), (name, terms) = case
        result = attempt(f"{w} writes, {r} reads, {name}", stream, peers[w], peers[r], terms)
        if result and result[1]:
            evidence.append((w, r, name, result))

    def judge(case):
        c, (w, r, name, (author, shown)) = case
        check = lambda: finish(start(peers[c], "check"), f"{author}\n{shown}\n")
        said = attempt(f"{c} checks what {r} kept of {w}, {name}", check)
        if said is not None and said.strip() != "position 17":
            failures.append(f"{c} says: {said}")

    with ThreadPoolExecutor(6) as pool:
        streams = list(itertools.product(itertools.product(peers, peers), STREAMS.items()))
        list(pool.map(one, streams))
        # each evidence goes to one more language, so that every language checks what every other one wrote
        checks = [(list(peers)[i % len(peers)], e) for i, e in enumerate(sorted(evidence))]
        checks += [(list(peers)[(i // len(peers)) % len(peers)], e) for i, e in enumerate(sorted(evidence))]
        list(pool.map(judge, checks))
    print(f"{len(peers)} languages: {', '.join(peers)}")
    print(f"{len(streams)} streams of 5 kinds and {len(checks)} pieces of evidence in {time.time() - began:.0f} s")
    print("\n".join(failures) if failures else "all of them fine")
    sys.exit(bool(failures))


if __name__ == "__main__":
    main()
