"""One side of a stream, for bindings/interop.py. The programs of all languages do the same."""

import sys
import time

from hapteron import *

COUNT = 100


def say(b):
    print(b.hex() if isinstance(b, bytes) else b, flush=True)


def hear():
    return bytes.fromhex(sys.stdin.readline())


def write(place, order, seal, window):
    answer, author = Answer(place, hear()), Key.generate(ML_DSA_65)
    source = Source(place, author, int(time.time()) + 600, order=order, window=window, label=b"peer", answer=answer)
    say(author.authority)
    say(source.frame)
    for i in range(COUNT):
        if source.room == 0:
            [say(f) for f in source.checkpoint(author)]
        message = b"message %d" % i
        source.add(message) if order == ANY and not seal else say(source.data(message))
    if window:
        [say(f) for f in source.checkpoint(author, last=True)]
    else:
        say(source.end())


def read(place, order, seal, window):
    me = Key.generate(ED25519)
    invitation = Invitation(place, me, offers=[(seal, X_WING)] if seal else [])
    say(invitation.frame)
    author, count, kept = hear(), 0, b""
    reader = Reader(place, author, hear(), me=me.authority, invitation=invitation, window=window, keep=10)
    while frame := hear():
        e = reader.take(frame)
        if e.kind == EVENT_CHECKPOINT:
            reader.settle()
        if e.message:
            assert e.message == b"message %d" % e.position
            count += 1
        if e.position == 17 and e.message:
            kept = frame if order == ANY else b""
    say(f"{count} messages, {reader.proven} proven, label {reader.label.decode()}")
    say(reader.evidence(17, kept) if window else b"")


def check(place):
    author, evidence = hear(), hear()
    say(f"position {place.check_evidence(author, b'message 17', evidence).position}")


if __name__ == "__main__":
    what, *numbers = sys.argv[1:]
    {"write": write, "read": read, "check": check}[what](Place("peer"), *map(int, numbers))
