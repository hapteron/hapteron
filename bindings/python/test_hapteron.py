"""python3 test_hapteron.py. With HAPTEROND and HAPTERON, the paths of the two programs, it also tests keys in another process."""

import contextlib
import hashlib
import io
import os
import random
import subprocess
import tempfile
import threading
import time
import unittest

from hapteron import *


class Elsewhere:
    """A signer whose key the library never sees: here, another process or a security module would sign the digest."""

    def __init__(self, algorithm):
        self._key = Key.generate(algorithm)
        self.authority = authority_of(algorithm, self._key.authority[5:])
        self.signed, self.broken = [], False

    def prove(self, place, kind, content):
        if self.broken:
            raise OSError("the security module does not answer")
        self.signed.append(kind)
        self.digest = place.digest(kind, content)
        return proof_of(self._key.prove(place, kind, content)[1:])


class Lamport:
    """An algorithm that the library does not have: a signature for one time, made of nothing but SHA-256."""

    NUMBER = -70999

    def __init__(self):
        self._secret = [[os.urandom(32), os.urandom(32)] for _ in range(256)]
        public = b"".join(hashlib.sha256(x).digest() for pair in self._secret for x in pair)
        self.authority = authority_of(self.NUMBER, public)

    @staticmethod
    def _bits(digest):
        return [digest[i // 8] >> i % 8 & 1 for i in range(256)]

    def prove(self, place, kind, content):
        bits = self._bits(place.digest(kind, content))
        return proof_of(b"".join(pair[bit] for pair, bit in zip(self._secret, bits)))

    @classmethod
    def check(cls, public, digest, signature):
        shown = [hashlib.sha256(signature[i : i + 32]).digest() for i in range(0, len(signature), 32)]
        bits = cls._bits(digest)
        return len(signature) == 32 * 256 and shown == [public[32 * n :][:32] for n in (2 * i + b for i, b in enumerate(bits))]


class Tests(unittest.TestCase):
    def setUp(self):
        self.place = Place("test")
        self.place.set_time(100)
        self.main, self.other = Key.generate(ML_DSA_65), Key.generate(ED25519)

    def refused(self, why):
        return self.assertRaisesRegex(Refused, f"^{why}$")

    def verify(self, authority, proof, kind=MESSAGE, content=b"x"):
        self.place.verify(authority, kind, content, proof)


class Proofs(Tests):
    def test_an_algorithm_from_outside(self):
        signer, place = Lamport(), Place("test").with_signature(Lamport.NUMBER, Lamport.check)
        both = Group(2, [signer, self.main])
        proof = both.prove(place, MESSAGE, b"x")
        place.verify(both.authority, MESSAGE, b"x", proof)
        with self.refused("invalid signature"):
            place.verify(both.authority, MESSAGE, b"y", proof)
        with self.refused("unknown algorithm"):
            self.verify(both.authority, proof)
        for wrong in [lambda *_: None, lambda *_: "yes", lambda *_: 1 / 0]:
            with self.refused("invalid signature"), contextlib.redirect_stderr(io.StringIO()):
                Place("test").with_signature(Lamport.NUMBER, wrong).verify(both.authority, MESSAGE, b"x", proof)

    def test_keys(self):
        for algorithm in [ML_DSA_44, ML_DSA_65, ML_DSA_87, ED25519, P256]:
            private = Key.new_private(algorithm)
            key = Key(algorithm, private)
            self.assertEqual(key.authority, Key(algorithm, private).authority)
            proof = key.prove(self.place, MESSAGE, b"x")
            self.verify(key.authority, proof)
            for wrong in [dict(content=b"y"), dict(kind=OPEN)]:
                with self.refused("invalid signature"):
                    self.verify(key.authority, proof, **wrong)
            with self.refused("invalid signature"):
                Place("elsewhere").verify(key.authority, MESSAGE, b"x", proof)
        with self.refused("unknown algorithm"):
            Key(1, b"x")
        proof = self.other.prove(self.place, MESSAGE, b"x")
        with self.refused("unknown algorithm"):
            Place("test").without(ED25519).verify(self.other.authority, MESSAGE, b"x", proof)

    def test_many_with_one_signature(self):
        contents, elsewhere = [b"%d" % i for i in range(1000)], Elsewhere(ML_DSA_65)
        for signer in [self.main, elsewhere, Key.generate(ML_DSA_65).shared(self.place)]:
            for content, proof in zip(contents, prove_all(self.place, signer, MESSAGE, contents)):
                self.verify(signer.authority, proof, content=content)
                self.assertLess(len(proof), 3310 + 330)
        self.assertEqual(elsewhere.signed, [LIST])
        self.assertEqual(prove_all(self.place, elsewhere, MESSAGE, []), [])

    def test_threads_share_signatures(self):
        key, done = Key.generate(ML_DSA_65).shared(self.place), []

        def work(t):
            for i in range(20):
                content = b"%d %d" % (t, i)
                done.append((content, key.prove(self.place, MESSAGE, content)))

        threads = [threading.Thread(target=work, args=(t,)) for t in range(16)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        self.assertEqual(len(done), 320)
        for content, proof in done:
            self.verify(key.authority, proof, content=content)

    def test_groups(self):
        both, any_of = Group(2, [self.main, self.other]), Group(1, [self.main.authority, self.other])
        self.assertEqual(both.authority, threshold(2, [self.main.authority, self.other.authority]))
        self.assertEqual(len(self.place.id(both.authority)), 32)
        self.verify(both.authority, both.prove(self.place, MESSAGE, b"x"))
        self.verify(any_of.authority, any_of.prove(self.place, MESSAGE, b"x"))
        with self.refused("too few members took part"):
            self.verify(both.authority, any_of.prove(self.place, MESSAGE, b"x"))

    def test_grants(self):
        worker = Limited(self.place, MESSAGE, self.other)
        g = grant(self.place, self.main, worker.authority, 50, 150)
        shown, short = Granted(g, worker), Granted(g, worker, recorded=True)
        self.verify(self.main.authority, shown.prove(self.place, MESSAGE, b"x"))
        with self.refused("outside a restriction"):
            self.verify(self.main.authority, shown.prove(self.place, OPEN, b"x"), kind=OPEN)
        with self.assertRaises(Refused):
            self.verify(self.main.authority, short.prove(self.place, MESSAGE, b"x"))
        self.place.record(g)
        self.verify(self.main.authority, short.prove(self.place, MESSAGE, b"x"))
        self.assertLess(len(short.prove(self.place, MESSAGE, b"x")), 200)
        self.place.set_time(151)
        with self.refused("too early or too late"):
            self.verify(self.main.authority, shown.prove(self.place, MESSAGE, b"x"))
        self.place.set_time(100)
        with self.assertRaises(Refused):
            self.place.revoke(self.main.authority, GRANT, g.content, revocation(self.place, self.other, GRANT, g.content))
        self.place.revoke(self.main.authority, GRANT, g.content, revocation(self.place, self.main, GRANT, g.content))
        for signer in [shown, short]:
            with self.refused("revoked"):
                self.verify(self.main.authority, signer.prove(self.place, MESSAGE, b"x"))

    def test_the_end_of_everything(self):
        with tempfile.TemporaryDirectory() as d:
            for time_ in range(3):
                place = Place("test", store=os.path.join(d, "store"))
                place.set_time(100)
                if time_ == 0:
                    before = Granted(grant(place, self.main, self.other.authority, 0, 200), self.other)
                    place.verify(self.main.authority, MESSAGE, b"x", before.prove(place, MESSAGE, b"x"))
                    place.revoke_all(self.main.authority, revocation_of_all(place, self.main))
                with self.assertRaises(Refused):
                    place.verify(self.main.authority, MESSAGE, b"x", before.prove(place, MESSAGE, b"x"))
                after = Granted(grant(place, self.main, self.other.authority, 0, 200), self.other)
                place.verify(self.main.authority, MESSAGE, b"x", after.prove(place, MESSAGE, b"x"))


class Streams(Tests):
    def pair(self, seal, author=None, **terms):
        author = author or self.main
        invitation = Invitation(self.place, self.other, 200, [(seal, X_WING), (AES_256_GCM, ML_KEM_768)] if seal else [])
        answer = Answer(self.place, invitation.frame)
        self.assertEqual(answer.reader, self.other.authority)
        source = Source(self.place, author, 200, answer=answer, label=b"test", introduce=True, **terms)
        more = dict(me=self.other.authority, invitation=invitation, keep=10)
        reader = Reader(self.place, None, source.frame, author_id=self.place.id(author.authority), **more)
        self.assertEqual((reader.author, reader.stream, reader.label), (author.authority, source.stream, b"test"))
        return source, reader

    def test_in_order(self):
        for seal in [0, HMAC_SHA_256, AES_256_GCM]:
            author = Elsewhere(ML_DSA_65)
            source, reader = self.pair(seal, author, window=50)
            for i in range(120):
                if source.room == 0:
                    author.broken = True
                    with self.assertRaises(OSError):
                        source.checkpoint(author)
                    author.broken = False
                    [checkpoint] = source.checkpoint(author)
                    self.assertEqual(reader.take(checkpoint).kind, EVENT_CHECKPOINT)
                    reader.settle()
                    self.assertEqual(reader.proven, i)
                message = b"message %d" % i
                frame = source.data(message)
                self.assertEqual(message in frame, seal != AES_256_GCM)
                self.assertEqual(reader.take(frame), (EVENT_MESSAGE if seal else EVENT_UNPROVEN, i, message))
                with self.refused("already read"):
                    reader.take(frame)
            reader.take(source.checkpoint(author, last=True)[0])
            reader.settle()
            self.assertEqual(reader.proven, 120)
            evidence = reader.evidence(77)
            check = lambda message: self.place.check_evidence(author.authority, message, evidence)
            self.assertEqual(check(b"message 77"), (77, source.stream, b"test"))
            with self.assertRaises(Refused):
                check(b"message 78")
            self.place.revoke(author.authority, OPEN, source.content, revocation(self.place, author, OPEN, source.content))
            with self.refused("revoked"):
                check(b"message 77")

    def test_any_order(self):
        source, reader = self.pair(CHACHA20_POLY1305, order=ANY, window=0)
        frames = [source.data(b"%d" % i) for i in range(40)] + [source.end()]
        random.shuffle(frames)
        got = sorted(reader.take(f) for f in frames)
        self.assertEqual(got[:40], [(EVENT_MESSAGE, i, b"%d" % i) for i in range(40)])
        self.assertEqual(got[40].kind, EVENT_END)
        with self.assertRaises(Refused):
            reader.take(frames[0])

    def test_any_order_for_everybody(self):
        source, reader = self.pair(0, order=ANY, window=50)
        [source.add(b"%d" % i) for i in range(40)]
        checkpoint, *frames = source.checkpoint(self.main)
        self.assertEqual(len(frames), 40)
        with self.refused("no checkpoint covers this message"):
            reader.take(frames[0])
        reader.take(checkpoint)
        reader.settle()
        random.shuffle(frames)
        for f in frames[:20]:
            e = reader.take(f)
            self.assertEqual((e.kind, e.message), (EVENT_MESSAGE, b"%d" % e.position))
            evidence = reader.evidence(e.position, f)
            self.assertEqual(self.place.check_evidence(self.main.authority, e.message, evidence).position, e.position)

    def test_signing_somewhere_else(self):
        source, reader = self.pair(0)
        frames = [source.data(b"a")]
        content = source.cut()
        frames.append(source.data(b"b"))  # the stream goes on while somebody signs
        frames += source.confirm(self.main.prove(self.place, CHECKPOINT, content))
        [reader.take(f) for f in frames]
        reader.settle()
        self.assertEqual(reader.proven, 1)

    def test_wrong_readers(self):
        source, _ = self.pair(HMAC_SHA_256, window=0)
        with self.refused("opened by somebody else"):
            Reader(self.place, self.other.authority, source.frame)
        with self.assertRaises(Refused):
            Reader(self.place, self.main.authority, source.frame)
        with self.refused("malformed bytes"):
            Reader(self.place, self.main.authority, b"")
        with self.refused("the reader did not say who it is"):
            Answer(self.place, Invitation(self.place, None, 200).frame)
        self.place.set_time(201)
        with self.refused("too early or too late"):
            Answer(self.place, Invitation(self.place, None, 200, []).frame)


@unittest.skipUnless("HAPTEROND" in os.environ, "HAPTEROND is not set")
class OtherProcess(unittest.TestCase):
    """The keys are in a hapterond. This process never sees them."""

    def test_remote(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:
            key, socket = os.path.join(d, "key"), os.path.join(d, "socket")
            tool = os.environ["HAPTERON"]
            authority = subprocess.check_output([tool, "keygen", "ml-dsa-65", key], text=True).strip()
            self.assertEqual(os.stat(key).st_mode & 0o777, 0o600)
            server = subprocess.Popen([os.environ["HAPTEROND"], "test", socket, f"main={key}"], stdout=subprocess.DEVNULL)
            try:
                while not os.path.exists(socket):
                    self.assertIsNone(server.poll())
                    time.sleep(0.01)
                place, signer = Place("test"), Key.remote(socket, "main")
                self.assertEqual(signer.authority.hex(), authority)
                place.verify(signer.authority, MESSAGE, b"x", signer.prove(place, MESSAGE, b"x"))
                with self.assertRaisesRegex(Refused, "outside a restriction"):
                    signer.prove(place, REVOKE, b"x")
                source = Source(place, signer, int(time.time()) + 60)
                reader = Reader(place, signer.authority, source.frame)
                for i in range(1000):
                    reader.take(source.data(b"%d" % i))
                reader.take(source.checkpoint(signer)[0])
                reader.settle()
                self.assertEqual(reader.proven, 1000)
                contents = [b"%d" % i for i in range(500)]
                for content, proof in zip(contents, prove_all(place, signer, MESSAGE, contents)):
                    place.verify(signer.authority, MESSAGE, content, proof)
                stat = subprocess.check_output([tool, "stat", socket], text=True)
                self.assertIn("503  statements", stat)
                self.assertIn("refused: outside a restriction", stat)
                # the same with the command line tool
                for name, content in [("message", b"hello"), ("other", b"hallo")]:
                    with open(os.path.join(d, name), "wb") as f:
                        f.write(content)
                message, other, proof = [os.path.join(d, n) for n in ["message", "other", "proof"]]
                subprocess.check_call([tool, "sign", "test", f"{socket}#main", message, proof])
                self.assertEqual(subprocess.check_output([tool, "verify", "test", authority, message, proof]), b"valid\n")
                bad = subprocess.run([tool, "verify", "test", authority, other, proof], capture_output=True, text=True)
                self.assertEqual((bad.returncode, bad.stderr), (1, "invalid signature\n"))
                with open(proof, "rb") as f:
                    place.verify(signer.authority, MESSAGE, b"hello", f.read())
            finally:
                server.kill()
                server.wait()


if __name__ == "__main__":
    unittest.main()
