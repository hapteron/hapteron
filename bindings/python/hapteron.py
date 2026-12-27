"""hapteron for Python 3.9 and later.

    place = Place("example")
    key = Key.generate(ML_DSA_65)
    proof = key.prove(place, MESSAGE, b"hello")
    place.verify(key.authority, MESSAGE, b"hello", proof)      # raises Refused if anything is wrong

A signer is anything with an `authority` (bytes) and a method `prove(place, kind, content)` that returns a proof: a `Key`,
several signers in a `Group`, or a class of your own whose key is somewhere else. See `authority_of` and `proof_of` for that.

This calls the C interface. The shared library is where HAPTERON_LIBRARY says, next to this file, or in ../lib. Python
threads go on while something is signed or checked.
"""

import ctypes
import os
import sys
import time
import traceback
from ctypes import POINTER, byref, c_char_p, c_int32, c_size_t, c_uint8, c_uint32, c_uint64, c_void_p
from enum import IntEnum
from typing import NamedTuple

SHA_256, SHA_384, SHA_512 = -16, -43, -44
ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S, ED25519, P256 = -48, -49, -50, -70101, -19, -9
HMAC_SHA_256, AES_256_GMAC, AES_256_GCM, CHACHA20_POLY1305 = -70140, -70141, 3, 24
ML_KEM_768, ML_KEM_1024, X_WING = 0x0041, 0x0042, 0x647A
GRANT, REVOKE, REVOKE_ALL, MESSAGE, INVITE, OPEN, CHECKPOINT, LIST = range(1, 9)
EVERY, ANY = 0, 1
EVENT_MESSAGE, EVENT_UNPROVEN, EVENT_CHECKPOINT, EVENT_END = 1, 2, 3, 4


class Reason(IntEnum):
    """Why something was refused. The numbers never change."""

    MALFORMED = 1
    TOO_LONG = 2
    TOO_DEEP = 3
    UNKNOWN_MODULE = 4
    WRONG_FORM = 5
    BAD_SIGNATURE = 10
    NOT_ALLOWED = 12
    TOO_FEW = 13
    NOT_IN_LIST = 14
    UNKNOWN_AUTHORITY = 15
    NOT_DIRECT = 20
    NOT_NOW = 21
    REVOKED = 22
    NOT_RECORDED = 23
    OTHER_AUTHOR = 30
    OTHER_READER = 31
    OTHER_INVITATION = 32
    OLD_EPOCH = 33
    OTHER_STREAM = 34
    NO_KEY = 35
    ANONYMOUS = 36
    WINDOW_TOO_LARGE = 37
    BAD_TAG = 40
    OUT_OF_ORDER = 41
    REPEATED = 42
    ENDED = 43
    OTHER_HISTORY = 44
    NO_CHECKPOINT = 45
    CHECKPOINT_DUE = 46
    NOTHING_NEW = 47
    NOT_SIGNED = 50
    NO_SPACE = 51
    BUSY = 52
    GONE = 53
    UNEXPECTED = 1000
    FILE = 1001
    ARGUMENT = 1002


class Refused(Exception):
    """The answer is no. `code` is one of `Reason`."""

    def __init__(self, code):
        super().__init__(_c.hpt_reason(code).decode())
        self.code = code


class _Bytes(ctypes.Structure):
    _fields_ = [("data", c_void_p), ("length", c_size_t)]


class _View(ctypes.Structure):
    _fields_ = [("data", c_char_p), ("length", c_size_t)]


class _Offer(ctypes.Structure):
    _fields_ = [("seal", c_int32), ("agreement", c_int32)]


class _Terms(ctypes.Structure):
    _fields_ = [
        ("order", c_uint8), ("introduce", c_uint8), ("window", c_uint32),
        ("audience", _View), ("label", _View), ("signer", _View), ("since", c_uint64), ("until", c_uint64),
    ]


class _Expect(ctypes.Structure):
    _fields_ = [
        ("author", _View), ("author_id", _View), ("me", _View), ("invitation", c_void_p),
        ("window", c_uint32), ("keep", c_uint32),
    ]


class _Event(ctypes.Structure):
    _fields_ = [("kind", c_uint8), ("position", c_uint64), ("offset", c_size_t), ("length", c_size_t)]


_Check = ctypes.CFUNCTYPE(c_int32, c_void_p, *[c_void_p, c_size_t] * 3)
_checks = []  # the library may call them for as long as anything exists that was made with their place


def _load():
    name = {"darwin": "libhapteron_c.dylib", "win32": "hapteron_c.dll"}.get(sys.platform, "libhapteron_c.so")
    here = os.path.dirname(os.path.abspath(__file__))
    places = [os.environ.get("HAPTERON_LIBRARY"), os.path.join(here, name), os.path.join(here, "..", "lib", name)]
    found = next((p for p in places if p and os.path.exists(p)), None)
    if not found:
        raise ImportError(f"{name} is missing: build it with bindings/build.sh, or set HAPTERON_LIBRARY")
    c = ctypes.CDLL(found)
    out, handle, views = POINTER(_Bytes), POINTER(c_void_p), POINTER(_View)
    signatures = {
        "hpt_place_new": [_View, c_int32, c_char_p, handle],
        "hpt_place_without": [c_void_p, c_int32],
        "hpt_place_with_signature": [c_void_p, c_int32, _Check, c_void_p, c_void_p],
        "hpt_verify": [c_void_p, _View, c_uint8, _View, _View],
        "hpt_digest": [c_void_p, c_uint8, _View, out],
        "hpt_list": [c_void_p, c_uint8, views, c_size_t, out],
        "hpt_list_proofs": [c_void_p, c_uint8, views, c_size_t, _View, out],
        "hpt_keygen": [c_int32, out],
        "hpt_key_new": [c_int32, _View, handle],
        "hpt_key_shared": [c_void_p, c_void_p, c_size_t, handle],
        "hpt_key_authority": [c_void_p, out],
        "hpt_key_prove": [c_void_p, c_void_p, c_uint8, _View, out],
        "hpt_key_prove_all": [c_void_p, c_void_p, c_uint8, views, c_size_t, out],
        "hpt_authority": [c_int32, _View, out],
        "hpt_proof": [_View, out],
        "hpt_id": [c_void_p, _View, out],
        "hpt_threshold": [c_uint8, views, c_size_t, out],
        "hpt_threshold_proof": [views, c_size_t, out],
        "hpt_limited": [c_void_p, c_uint8, _View, out],
        "hpt_limited_proof": [_View, _View, out],
        "hpt_grant": [c_void_p, _View, _View, c_uint64, c_uint64, out],
        "hpt_granted_proof": [c_void_p, _View, c_uint64, c_uint64, _View, _View, out],
        "hpt_record": [c_void_p, _View, _View, c_uint64, c_uint64, _View],
        "hpt_revoke": [c_void_p, _View, c_uint8, _View, _View],
        "hpt_revoke_all_content": [c_void_p, _View, out],
        "hpt_revoke_all": [c_void_p, _View, _View],
        "hpt_invitation_new": [c_void_p, _View, c_uint64, POINTER(_Offer), c_size_t, handle, out],
        "hpt_invitation_frame": [c_void_p, _View, out],
        "hpt_accept": [c_void_p, _View, handle, out],
        "hpt_draft_new": [c_void_p, _View, POINTER(_Terms), c_void_p, handle, out],
        "hpt_source_new": [c_void_p, _View, handle, out],
        "hpt_source_data": [c_void_p, _View, c_void_p, c_size_t, POINTER(c_size_t)],
        "hpt_source_add": [c_void_p, _View],
        "hpt_source_cut": [c_void_p, c_uint8, out],
        "hpt_source_checkpoint": [c_void_p, _View, out],
        "hpt_source_put_back": [c_void_p],
        "hpt_source_next": [c_void_p, out],
        "hpt_source_end": [c_void_p, out],
        "hpt_reader_new": [c_void_p, POINTER(_Expect), _View, handle],
        "hpt_reader_about": [c_void_p, out, out, out],
        "hpt_reader_take": [c_void_p, c_void_p, c_size_t, POINTER(_Event)],
        "hpt_reader_settle": [c_void_p],
        "hpt_reader_evidence": [c_void_p, c_uint64, _View, out],
        "hpt_check_evidence": [c_void_p, _View, _View, _View, POINTER(c_uint64), out, out],
    }
    if sys.platform != "win32":
        signatures["hpt_key_remote"] = [c_char_p, c_char_p, handle]

    def check(code, _function, _arguments):
        if code:
            raise Refused(code)

    for name, arguments in signatures.items():
        f = getattr(c, name)
        f.argtypes, f.restype, f.errcheck = arguments, c_int32, check
    for what in ["place", "key", "invitation", "answer", "draft", "source", "reader"]:
        f = getattr(c, f"hpt_{what}_free")
        f.argtypes, f.restype = [c_void_p], None
    others = {
        "hpt_release": ([_Bytes], None), "hpt_reason": ([c_int32], c_char_p), "hpt_version": ([], c_uint32),
        "hpt_place_set_time": ([c_void_p, c_uint64], None), "hpt_source_overhead": ([c_void_p], c_size_t),
        "hpt_source_room": ([c_void_p], c_size_t), "hpt_reader_proven": ([c_void_p], c_uint64),
    }
    for name, (arguments, result) in others.items():
        f = getattr(c, name)
        f.argtypes, f.restype = arguments, result
    if c.hpt_version() != 1:
        raise ImportError(f"{found} has another version of the interface")
    return c


_c = _load()


def _view(b):
    b = bytes(b)
    return _View(b, len(b))


def _views(all_bytes):
    return (_View * len(all_bytes))(*[_view(b) for b in all_bytes])


def _bytes(b):
    try:
        return ctypes.string_at(b.data, b.length) if b.length else b""
    finally:
        _c.hpt_release(b)


def _result(function, *arguments):
    out = _Bytes()
    function(*arguments, byref(out))
    return _bytes(out)


class _Handle:
    """Something that the library keeps for us."""

    _what = ""
    _h = None

    def __del__(self):
        if self._h:
            getattr(_c, f"hpt_{self._what}_free")(self._h)

    def _give(self):
        """The library takes it over."""
        if not self._h:
            raise ValueError("this was used already")
        h, self._h = self._h, None
        return h


# ---- Where statements count ----


class Shown(NamedTuple):
    """What evidence proves: the message has this position in this stream."""

    position: int
    stream: bytes
    label: bytes


class Place(_Handle):
    """Where statements count: a name, the algorithms, the time, and what was revoked.

    What is signed for one domain does not count in another. `store` is a file that remembers grants and revocations.
    Without it, they are remembered in memory only.
    """

    _what = "place"

    def __init__(self, domain, hash=SHA_256, store=None):
        h = c_void_p()
        domain = domain.encode() if isinstance(domain, str) else domain
        _c.hpt_place_new(_view(domain), hash, None if store is None else os.fsencode(store), byref(h))
        self._h = h.value

    def set_time(self, now):
        """Use this time instead of the clock, in seconds since 1970. 0 goes back to the clock."""
        _c.hpt_place_set_time(self._h, now)

    def without(self, algorithm):
        """This algorithm does not count here any more. Call this first."""
        _c.hpt_place_without(self._h, algorithm)
        return self

    def with_signature(self, algorithm, check):
        """A signature algorithm that the library does not have. `check(public_key, digest, signature)` returns True if the
        signature is right. Everything else counts as a no, and so does an exception. The number is up to you: those below
        -65536 are for private use. Call this first."""

        def ask(_context, key, key_length, digest, digest_length, signature, signature_length):
            read = ctypes.string_at
            try:
                answer = check(read(key, key_length), read(digest, digest_length), read(signature, signature_length))
                return 1 if answer is True else 0
            except Exception:
                traceback.print_exc()
                return 0

        function = _Check(ask)
        _checks.append(function)
        _c.hpt_place_with_signature(self._h, algorithm, function, None, None)
        return self

    def id(self, authority):
        """The hash of an authority, which is always short."""
        return _result(_c.hpt_id, self._h, _view(authority))

    def digest(self, kind, content):
        """What the signature of a key covers."""
        return _result(_c.hpt_digest, self._h, kind, _view(content))

    def verify(self, authority, kind, content, proof):
        """Raise `Refused` unless this authority authorised this content."""
        _c.hpt_verify(self._h, _view(authority), kind, _view(content), _view(proof))

    def check_evidence(self, author, message, evidence):
        """Raise `Refused` unless this was a message of a stream of this author."""
        position, stream, label = c_uint64(), _Bytes(), _Bytes()
        _c.hpt_check_evidence(
            self._h, _view(author), _view(message), _view(evidence), byref(position), byref(stream), byref(label)
        )
        return Shown(position.value, _bytes(stream), _bytes(label))

    def record(self, grant):
        """Remember a grant, so that proofs need not show it any more."""
        g = grant
        _c.hpt_record(self._h, _view(g.grantor), _view(g.grantee), g.since, g.until, _view(g.evidence))

    def revoke(self, author, kind, content, evidence):
        """End a grant or a stream for good. See `revocation`."""
        _c.hpt_revoke(self._h, _view(author), kind, _view(content), _view(evidence))

    def revoke_all(self, author, evidence):
        """End everything that this author signed so far. See `revocation_of_all`."""
        _c.hpt_revoke_all(self._h, _view(author), _view(evidence))


# ---- Signers ----


class Key(_Handle):
    """A private key that the library holds. Many threads can use it at the same time."""

    _what = "key"

    def __init__(self, algorithm, private):
        h = c_void_p()
        _c.hpt_key_new(algorithm, _view(private), byref(h))
        self._set(h)

    def _set(self, h):
        self._h = h.value
        self.authority = _result(_c.hpt_key_authority, self._h)
        return self

    @staticmethod
    def new_private(algorithm):
        """A new private key, to keep in a safe place."""
        return _result(_c.hpt_keygen, algorithm)

    @classmethod
    def generate(cls, algorithm):
        """A new key that is gone when the program ends."""
        return cls(algorithm, cls.new_private(algorithm))

    @classmethod
    def remote(cls, socket, name):
        """A key that a hapterond keeps in another process."""
        h = c_void_p()
        _c.hpt_key_remote(os.fsencode(socket), name.encode(), byref(h))
        return cls.__new__(cls)._set(h)

    def shared(self, place, most=100_000):
        """For many threads: what they want to have signed at the same time shares a signature. This takes the key over."""
        h = c_void_p()
        _c.hpt_key_shared(place._h, self._give(), most, byref(h))
        return Key.__new__(Key)._set(h)

    def prove(self, place, kind, content):
        """The proof that this authority authorises this content."""
        return _result(_c.hpt_key_prove, place._h, self._h, kind, _view(content))

    def _prove_all(self, place, kind, contents):
        out = (_Bytes * len(contents))()
        _c.hpt_key_prove_all(place._h, self._h, kind, _views(contents), len(contents), out)
        return [_bytes(b) for b in out]


def authority_of(algorithm, public_key):
    """The authority of a key that something else keeps."""
    return _result(_c.hpt_authority, algorithm, _view(public_key))


def proof_of(signature):
    """The proof that a signature of `Place.digest` makes."""
    return _result(_c.hpt_proof, _view(signature))


def threshold(need, members):
    """The authority of at least `need` of these authorities."""
    return _result(_c.hpt_threshold, need, _views(members), len(members))


class Group:
    """At least `need` of these together. A member is a signer, or just the authority of one that does not take part."""

    def __init__(self, need, members):
        self._members = members
        self.authority = threshold(need, [m if isinstance(m, bytes) else m.authority for m in members])

    def prove(self, place, kind, content):
        parts = [b"" if isinstance(m, bytes) else m.prove(place, kind, content) for m in self._members]
        return _result(_c.hpt_threshold_proof, _views(parts), len(parts))


class Limited:
    """A signer for only one kind of statement in one place."""

    def __init__(self, place, kind, signer):
        self._signer = signer
        self.authority = _result(_c.hpt_limited, place._h, kind, _view(signer.authority))

    def prove(self, place, kind, content):
        return _result(_c.hpt_limited_proof, _view(content), _view(self._signer.prove(place, kind, content)))


class Grant(NamedTuple):
    """The grantor gave its word to the grantee, from one second to another, both included."""

    grantor: bytes
    grantee: bytes
    since: int
    until: int
    evidence: bytes
    content: bytes


def grant(place, grantor, grantee, since, until):
    """Let the signer `grantor` give its word to the authority `grantee`."""
    content = _result(_c.hpt_grant, place._h, _view(grantor.authority), _view(grantee), since, until)
    return Grant(grantor.authority, bytes(grantee), since, until, grantor.prove(place, GRANT, content), content)


class Granted:
    """A signer that got a grant. It speaks for the grantor. With `recorded`, proofs are short, but they convince only
    places that have recorded the grant."""

    def __init__(self, grant, signer, recorded=False):
        self._grant, self._signer, self._shown = grant, signer, b"" if recorded else grant.evidence
        self.authority = grant.grantor

    def prove(self, place, kind, content):
        g, proof = self._grant, self._signer.prove(place, kind, content)
        return _result(
            _c.hpt_granted_proof, place._h, _view(g.grantee), g.since, g.until, _view(self._shown), _view(proof)
        )


def prove_all(place, signer, kind, contents):
    """Proofs for many statements of one kind, with one signature if possible."""
    if isinstance(signer, Key):
        return signer._prove_all(place, kind, contents)
    if len(contents) < 2:
        return [signer.prove(place, kind, c) for c in contents]
    views, n = _views(contents), len(contents)
    proof = signer.prove(place, LIST, _result(_c.hpt_list, place._h, kind, views, n))
    out = (_Bytes * n)()
    _c.hpt_list_proofs(place._h, kind, views, n, _view(proof), out)
    return [_bytes(b) for b in out]


def revocation(place, author, kind, content):
    """The evidence for `Place.revoke`. `kind` and `content` are those of the statement that began it: `GRANT` and
    `Grant.content`, or `OPEN` and `Source.content`."""
    return author.prove(place, REVOKE, place.digest(kind, content))


def revocation_of_all(place, author):
    """The evidence for `Place.revoke_all`."""
    content = _result(_c.hpt_revoke_all_content, place._h, _view(author.authority))
    return author.prove(place, REVOKE_ALL, content)


# ---- Streams ----


class Invitation(_Handle):
    """A reader asks for a stream. Send `frame` to the source.

    `offers` are pairs of a seal and a key agreement, the best one first. With none, there is no key. Nobody encrypts for a
    reader that does not say who it is.
    """

    _what = "invitation"

    def __init__(self, place, me=None, until=None, offers=((AES_256_GCM, X_WING),)):
        h, content = c_void_p(), _Bytes()
        until = int(time.time()) + 60 if until is None else until
        name, pairs = _view(me.authority if me else b""), (_Offer * len(offers))(*[_Offer(*o) for o in offers])
        _c.hpt_invitation_new(place._h, name, until, pairs, len(offers), byref(h), byref(content))
        self._h, content = h.value, _bytes(content)
        proof = me.prove(place, INVITE, content) if me else b""
        self.frame = _result(_c.hpt_invitation_frame, self._h, _view(proof))


class Answer(_Handle):
    """The source checked an invitation and agreed on a key. Look whether `reader` is welcome before you go on."""

    _what = "answer"

    def __init__(self, place, invitation):
        h, reader = c_void_p(), _Bytes()
        _c.hpt_accept(place._h, _view(invitation), byref(h), byref(reader))
        self._h, self.reader = h.value, _bytes(reader)


class Source(_Handle):
    """The sending side of a stream. Send `frame` first. One thread at a time.

    order      EVERY: all messages arrive in order. ANY: some may be lost, and in any order
    window     how many messages may wait for a checkpoint, 0: no checkpoints
    audience   the only authority that may read. An invitation decides this if there is one
    label      for the application
    signer     another authority that signs the checkpoints
    introduce  send the author's authority along, for readers that know only its hash
    """

    _what = "source"

    def __init__(self, place, author, until, *, order=EVERY, window=1000, audience=b"", label=b"", signer=b"", since=0,
                 introduce=False, answer=None):
        draft, h, content, frame = c_void_p(), c_void_p(), _Bytes(), _Bytes()
        terms = _Terms(order, introduce, window, _view(audience), _view(label), _view(signer), since, until)
        taken = answer._give() if answer else None
        _c.hpt_draft_new(place._h, _view(author.authority), byref(terms), taken, byref(draft), byref(content))
        self.content = _bytes(content)
        try:
            proof = author.prove(place, OPEN, self.content)
        except BaseException:
            _c.hpt_draft_free(draft)
            raise
        _c.hpt_source_new(draft, _view(proof), byref(h), byref(frame))
        self._h, self._place, self.frame = h.value, place, _bytes(frame)

    @property
    def stream(self):
        """What the stream is known by."""
        return self._place.digest(OPEN, self.content)

    @property
    def room(self):
        """How many messages fit before a checkpoint has to be sent."""
        return _c.hpt_source_room(self._h)

    def data(self, message):
        """The frame for a message. Not for streams for everybody in any order."""
        n = c_size_t()
        out = ctypes.create_string_buffer(len(message) + _c.hpt_source_overhead(self._h))
        _c.hpt_source_data(self._h, _view(message), out, len(out), byref(n))
        return out.raw[:n.value]

    def add(self, message):
        """For streams for everybody in any order: the message can be sent after the next checkpoint."""
        _c.hpt_source_add(self._h, _view(message))

    def checkpoint(self, signer, last=False):
        """One signature for everything since the last time. The first frame is the checkpoint, the others are the messages
        that were added. `last`: nothing follows."""
        content = self.cut(last)
        try:
            return self.confirm(signer.prove(self._place, CHECKPOINT, content))
        except BaseException:
            self.put_back()
            raise

    def cut(self, last=False):
        """The first half of `checkpoint`: the content of the statement `CHECKPOINT` that has to be signed. The stream can
        go on in the meantime."""
        return _result(_c.hpt_source_cut, self._h, last)

    def confirm(self, proof):
        """The second half of `checkpoint`: the frames to send."""
        frames = [_result(_c.hpt_source_checkpoint, self._h, _view(proof))]
        while frames[-1]:
            frames.append(_result(_c.hpt_source_next, self._h))
        return frames[:-1]

    def put_back(self):
        """Nobody signed what was cut. The messages wait again."""
        _c.hpt_source_put_back(self._h)

    def end(self):
        """For streams with a key and without checkpoints: nothing follows."""
        return _result(_c.hpt_source_end, self._h)


class Event(NamedTuple):
    """What a frame brought: `EVENT_MESSAGE`, a genuine message; `EVENT_UNPROVEN`, one that counts only once
    `Reader.proven` is above its position; `EVENT_CHECKPOINT`; or `EVENT_END`, nothing follows."""

    kind: int
    position: int
    message: bytes


class Reader(_Handle):
    """The receiving side of a stream. One thread at a time.

    author     who the stream has to come from, or the hash of it as `author_id` if the stream introduces its author
    me         the authority of this reader
    window     the most messages that may wait for a checkpoint
    keep       how many checkpoints to keep, the newest ones, so that messages can be proven to others
    """

    _what = "reader"

    def __init__(self, place, author, frame, *, author_id=b"", me=b"", invitation=None, window=1 << 20, keep=0):
        h = c_void_p()
        expect = _Expect(
            _view(author or b""), _view(author_id), _view(me), invitation and invitation._h, window, keep
        )
        _c.hpt_reader_new(place._h, byref(expect), _view(frame), byref(h))
        self._h = h.value
        author, stream, label = _Bytes(), _Bytes(), _Bytes()
        _c.hpt_reader_about(self._h, byref(author), byref(stream), byref(label))
        self.author, self.stream, self.label = _bytes(author), _bytes(stream), _bytes(label)

    def take(self, frame):
        """What a frame brings."""
        e, buffer = _Event(), ctypes.create_string_buffer(bytes(frame), max(len(frame), 1))
        _c.hpt_reader_take(self._h, buffer, len(frame), byref(e))
        return Event(e.kind, e.position, buffer.raw[e.offset:e.offset + e.length])

    def settle(self):
        """Check the checkpoints that arrived. In a stream in order, one signature covers all of them."""
        _c.hpt_reader_settle(self._h)

    @property
    def proven(self):
        """In a stream in order, all messages below this position are proven by a signature."""
        return _c.hpt_reader_proven(self._h)

    def evidence(self, position, frame=b""):
        """Something that proves one message to others. `frame` is needed for streams for everybody in any order."""
        return _result(_c.hpt_reader_evidence, self._h, position, _view(frame))
