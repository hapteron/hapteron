"""hapteron for Python 3.9 and later.

    place = Place("example")
    key = Key.generate(ML_DSA_65)
    proof = key.prove(place, MESSAGE, b"hello")
    place.verify(key.authority, MESSAGE, b"hello", proof)      # raises Refused if anything is wrong

A signer is anything with an `authority` (bytes) and a method `prove(place, kind, content)` that returns a proof: a `Key`,
several signers in a `Group`, or a class of your own whose key is somewhere else. See `authority_of` and `proof_of` for that.

All times are seconds since 1970.

This calls the C interface. The shared library is where HAPTERON_LIBRARY says, next to this file, or in ../lib. Python
threads go on while something is signed or checked.
"""

import ctypes
import operator
import os
import sys
import traceback
from ctypes import POINTER, byref, c_char_p, c_int32, c_size_t, c_uint8, c_uint16, c_uint32, c_uint64, c_void_p
from enum import IntEnum
from typing import NamedTuple

SHA_256, SHA_384, SHA_512 = -16, -43, -44
ML_DSA_44, ML_DSA_65, ML_DSA_87, SLH_DSA_SHA2_128S, ED25519, P256 = -48, -49, -50, -70101, -19, -9
HMAC_SHA_256, AES_256_GMAC, AES_256_GCM, CHACHA20_POLY1305 = -70140, -70141, 3, 24
ML_KEM_768, ML_KEM_1024, X_WING = 0x0041, 0x0042, 0x647A
GRANT, REVOKE, REVOKE_ALL, MESSAGE, INVITE, OPEN, CHECKPOINT, LIST = range(1, 9)
EVERY, ANY = 0, 1
EVENT_MESSAGE, EVENT_UNPROVEN, EVENT_CHECKPOINT, EVENT_END = 1, 2, 3, 4
FRAME_INVITATION, FRAME_OPENING, FRAME_MESSAGE, FRAME_CHECKPOINT, FRAME_EVIDENCE, FRAME_GRANT, FRAME_REVOCATION = range(1, 8)


class Reason(IntEnum):
    """Why something was refused. The numbers never change. README.md says what to do about each of them."""

    MALFORMED = 1
    TOO_LONG = 2
    TOO_DEEP = 3
    UNKNOWN_MODULE = 4
    WRONG_FORM = 5
    BAD_KEY = 6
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
    NOT_THIS_KIND = 38
    NEW_EPOCH = 39
    BAD_TAG = 40
    OUT_OF_ORDER = 41
    REPEATED = 42
    ENDED = 43
    OTHER_HISTORY = 44
    NO_CHECKPOINT = 45
    CHECKPOINT_DUE = 46
    NOTHING_NEW = 47
    TOO_LATE = 48
    NOT_SIGNED = 50
    NO_SPACE = 51
    BUSY = 52
    GONE = 53
    OTHER_PLACE = 54
    OTHER_KEY = 55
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


class _Header(ctypes.Structure):
    _fields_ = [
        ("length", c_uint32), ("type", c_uint16), ("last", c_uint8), ("stream", c_uint8 * 8), ("position", c_uint64),
    ]


def _whole(n, bits):
    """ctypes would cut a number that does not fit, and make a large one out of -1."""
    n = operator.index(n)
    if not 0 <= n < 1 << bits:
        raise ValueError(f"{n} is not between 0 and 2^{bits}")
    return n


class _Checked(NamedTuple):
    """The type of a number that comes from the application."""

    c_type: type
    bits: int


_u8, _u32, _u64, _size = _Checked(c_uint8, 8), _Checked(c_uint32, 32), _Checked(c_uint64, 64), _Checked(c_size_t, 63)
_time = _Checked(c_uint64, 63)


def _careful(function, arguments):
    """The same function, but it checks the numbers first."""
    function.argtypes = [a.c_type if isinstance(a, _Checked) else a for a in arguments]
    places = [(i, a.bits) for i, a in enumerate(arguments) if isinstance(a, _Checked)]

    def call(*given):
        given = list(given)
        for i, bits in places:
            given[i] = _whole(given[i], bits)
        return function(*given)

    return call if places else function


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
        "hpt_place_set_time": [c_void_p, _time],
        "hpt_frame": [_View, POINTER(_Header)],
        "hpt_verify": [c_void_p, _View, _u8, _View, _View],
        "hpt_verify_digest": [c_void_p, _View, _View, _View, out, POINTER(c_uint64)],
        "hpt_digest": [c_void_p, _u8, _View, out],
        "hpt_digester_new": [c_void_p, _u8, handle],
        "hpt_digester_add": [c_void_p, _View],
        "hpt_digester_finish": [c_void_p, out],
        "hpt_list": [c_void_p, _u8, views, c_size_t, out],
        "hpt_list_proofs": [c_void_p, _u8, views, c_size_t, _View, out],
        "hpt_keygen": [c_int32, out],
        "hpt_key_new": [c_int32, _View, handle],
        "hpt_key_open": [c_char_p, handle],
        "hpt_key_shared": [c_void_p, c_void_p, _size, handle],
        "hpt_key_authority": [c_void_p, out],
        "hpt_key_prove": [c_void_p, c_void_p, _u8, _View, out],
        "hpt_key_prove_digest": [c_void_p, _View, out],
        "hpt_key_prove_all": [c_void_p, c_void_p, _u8, views, c_size_t, out],
        "hpt_authority": [c_int32, _View, out],
        "hpt_proof": [_View, out],
        "hpt_id": [c_void_p, _View, out],
        "hpt_threshold": [_u32, views, c_size_t, out],
        "hpt_threshold_proof": [views, c_size_t, out],
        "hpt_limited": [c_void_p, _u8, _View, out],
        "hpt_limited_proof": [_View, _View, out],
        "hpt_grant": [c_void_p, _View, _View, _time, _time, out, out],
        "hpt_signed": [_View, _View, out],
        "hpt_grant_read": [_View, out, out, *[POINTER(c_uint64)] * 3],
        "hpt_check_grant": [c_void_p, _View],
        "hpt_granted_proof": [c_void_p, _View, _u8, _View, out],
        "hpt_record": [c_void_p, _View],
        "hpt_revocation": [c_void_p, _View, _View, out, out],
        "hpt_revocation_of_all": [c_void_p, _View, out, out],
        "hpt_revoke": [c_void_p, _View],
        "hpt_revocation_author": [_View, out],
        "hpt_invitation_new": [c_void_p, _View, _time, POINTER(_Offer), c_size_t, handle, out],
        "hpt_invitation_frame": [c_void_p, _View, out],
        "hpt_accept": [c_void_p, _View, handle, out],
        "hpt_draft_new": [c_void_p, _View, POINTER(_Terms), c_void_p, handle, out],
        "hpt_source_new": [c_void_p, _View, handle, out],
        "hpt_source_about": [c_void_p, out, POINTER(c_uint64), POINTER(c_uint8)],
        "hpt_source_data": [c_void_p, _View, c_void_p, c_size_t, POINTER(c_size_t)],
        "hpt_source_add": [c_void_p, _View],
        "hpt_source_cut": [c_void_p, c_uint8, out],
        "hpt_source_checkpoint": [c_void_p, _View, out],
        "hpt_source_put_back": [c_void_p],
        "hpt_source_next": [c_void_p, out],
        "hpt_source_end": [c_void_p, out],
        "hpt_reader_new": [c_void_p, POINTER(_Expect), _View, handle],
        "hpt_reader_about": [c_void_p, out, out, out, out, POINTER(c_uint64), POINTER(c_uint8)],
        "hpt_reader_take": [c_void_p, c_void_p, c_size_t, POINTER(_Event)],
        "hpt_reader_settle": [c_void_p],
        "hpt_reader_evidence": [c_void_p, _u64, _View, out],
        "hpt_check_evidence": [c_void_p, _View, _View, _View, POINTER(c_uint64), out, out],
    }
    if sys.platform != "win32":
        signatures["hpt_key_remote"] = [c_char_p, c_char_p, _u8, handle]

    def check(code, _function, _arguments):
        if code:
            raise Refused(code)

    for name, arguments in signatures.items():
        f = getattr(c, name)
        f.restype, f.errcheck = c_int32, check
        setattr(c, name, _careful(f, arguments))
    for what in ["place", "digester", "key", "invitation", "answer", "draft", "source", "reader"]:
        f = getattr(c, f"hpt_{what}_free")
        f.argtypes, f.restype = [c_void_p], None
    others = {
        "hpt_release": ([_Bytes], None), "hpt_reason": ([c_int32], c_char_p), "hpt_version": ([], c_uint32),
        "hpt_place_time": ([c_void_p], c_uint64), "hpt_source_overhead": ([c_void_p], c_size_t),
        "hpt_source_room": ([c_void_p], c_size_t), "hpt_reader_proven": ([c_void_p], c_uint64),
        "hpt_reader_ended": ([c_void_p], c_uint8),
    }
    for name, (arguments, result) in others.items():
        f = getattr(c, name)
        f.argtypes, f.restype = arguments, result
    if c.hpt_version() != 2:
        raise ImportError(f"{found} has another version of the interface")
    return c


_c = _load()


def _view(b):
    b = b if type(b) is bytes else bytes(memoryview(b))  # bytes(5) would be five zeros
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


def _results(function, *arguments):
    """The same for two of them."""
    a, b = _Bytes(), _Bytes()
    function(*arguments, byref(a), byref(b))
    return _bytes(a), _bytes(b)


def _split(joined):
    """Several byte strings, each with its length in three bytes in front."""
    found = []
    while joined:
        end = 3 + int.from_bytes(joined[:3], "big")
        found.append(joined[3:end])
        joined = joined[end:]
    return found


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


# ---- Frames ----


class Header(NamedTuple):
    """What a frame is: its length in bytes, and one of `FRAME_MESSAGE`, `FRAME_CHECKPOINT` and so on. Only a message and a
    checkpoint also have `last`, nothing follows; `stream`, the first bytes of `Reader.stream`; and the `position` of the
    message, or of the first message that the checkpoint covers."""

    length: int
    type: int
    last: bool
    stream: bytes
    position: int

    @staticmethod
    def read(data):
        """What the next frame is, or `None` if fewer than 8 bytes of it are there. `data` may end before the frame does, or go
        on after it: `length` says how to take the frame out of what arrives over a connection. `stream` and `position` need
        the first 24 bytes. This checks nothing."""
        h, begin = _Header(), bytes(memoryview(data)[:24])
        _c.hpt_frame(_view(begin), byref(h))
        stream = bytes(h.stream) if h.type in (FRAME_MESSAGE, FRAME_CHECKPOINT) and len(begin) == 24 else b""
        return Header(h.length, h.type, h.last == 1, stream, h.position) if h.length else None


# ---- Where statements count ----


class Signers(NamedTuple):
    """Who signed: the authorities of the keys, which are those of the grantee if there was a grant. `until` is the last second
    in which all grants in the proof count, or 2^64 - 1 if there are none."""

    keys: list
    until: int


class Shown(NamedTuple):
    """What evidence proves: the message has this position in this stream."""

    position: int
    stream: bytes
    label: bytes


class Place(_Handle):
    """Where statements count: a name, the algorithms, the time, and what was revoked.

    What is signed for one domain does not count in another. `store` is a file that remembers grants and revocations.
    Without it, they are remembered in memory only. Several programs can use the same file at the same time. What one of them
    writes, the others know a tenth of a second later.
    """

    _what = "place"

    def __init__(self, domain, hash=SHA_256, store=None):
        h = c_void_p()
        domain = domain.encode() if isinstance(domain, str) else domain
        _c.hpt_place_new(_view(domain), hash, None if store is None else os.fsencode(store), byref(h))
        self._h = h.value

    @property
    def time(self):
        """The time that the place uses: that of the clock, unless another one was set."""
        return _c.hpt_place_time(self._h)

    def set_time(self, now):
        """Use this time instead of the clock. 0 goes back to the clock."""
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
        """What the signature of a key covers. For a content that arrives in pieces, see `Digester`."""
        return _result(_c.hpt_digest, self._h, kind, _view(content))

    def verify(self, authority, kind, content, proof):
        """Raise `Refused` unless this authority authorised this content."""
        _c.hpt_verify(self._h, _view(authority), kind, _view(content), _view(proof))

    def verify_digest(self, authority, digest, proof):
        """The same for a `digest` of a content, and who signed: `Signers`."""
        keys, until = _Bytes(), c_uint64()
        _c.hpt_verify_digest(self._h, _view(authority), _view(digest), _view(proof), byref(keys), byref(until))
        return Signers(_split(_bytes(keys)), until.value)

    def check_evidence(self, author, message, evidence):
        """Raise `Refused` unless this was a message of a stream of this author."""
        position, stream, label = c_uint64(), _Bytes(), _Bytes()
        _c.hpt_check_evidence(
            self._h, _view(author), _view(message), _view(evidence), byref(position), byref(stream), byref(label)
        )
        return Shown(position.value, _bytes(stream), _bytes(label))

    def check_grant(self, grant):
        """Raise `Refused` unless this grant counts now."""
        _c.hpt_check_grant(self._h, _view(grant))

    def record(self, grant):
        """Check a grant, and remember it until it ends, so that proofs need not contain it. Anybody can make grants, so look at
        the grantor first if this one comes from a stranger."""
        _c.hpt_record(self._h, _view(grant))

    def revoke(self, revocation):
        """Check a revocation, and remember it for good. It counts only where this was called, so every place needs it. It does
        no harm if it arrives twice or late. See `revocation` and `revocation_of_all`.

        Anybody can revoke what they signed themselves, so look at the `revocation_author` first if this one comes from a
        stranger."""
        _c.hpt_revoke(self._h, _view(revocation))


class Digester(_Handle):
    """`Place.digest` for a content that arrives in pieces, for example from a large file: `add` each of them, then `finish`."""

    _what = "digester"

    def __init__(self, place, kind):
        h = c_void_p()
        _c.hpt_digester_new(place._h, kind, byref(h))
        self._h = h.value

    def add(self, piece):
        _c.hpt_digester_add(self._h, _view(piece))

    def finish(self):
        """The digest."""
        return _result(_c.hpt_digester_finish, self._give())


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
    def open(cls, path):
        """The key in a file that `hapteron keygen` made."""
        h = c_void_p()
        _c.hpt_key_open(os.fsencode(path), byref(h))
        return cls.__new__(cls)._set(h)

    @classmethod
    def remote(cls, socket, name, alone=False):
        """A key that a hapterond keeps in another process. That hapterond works for one domain, and refuses to sign for another
        one. With `alone`, every proof has a signature of its own. Without it, statements that wait at the same time share one,
        and their proofs are lists. Some verifiers cannot check lists, for example contracts on a blockchain."""
        h = c_void_p()
        _c.hpt_key_remote(os.fsencode(socket), name.encode(), alone, byref(h))
        return cls.__new__(cls)._set(h)

    def shared(self, place, most=100_000):
        """For many threads: what they want to have signed for this place at the same time shares a signature. This takes the key
        over."""
        h, most = c_void_p(), _whole(most, 63)
        _c.hpt_key_shared(place._h, self._give(), most, byref(h))
        return Key.__new__(Key)._set(h)

    def prove(self, place, kind, content):
        """The proof that this authority authorises this content."""
        return _result(_c.hpt_key_prove, place._h, self._h, kind, _view(content))

    def prove_digest(self, digest):
        """The same for the `digest` of a content. Not for keys that are `remote` or `shared`, because these need the content."""
        return _result(_c.hpt_key_prove_digest, self._h, _view(digest))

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


def grant(place, grantor, grantee, since, until):
    """The signer `grantor` lets the authority `grantee` sign for it, from one second to another, both included. Let the grant
    begin some minutes ago, because clocks differ. The result is a byte string, to be stored and sent."""
    unsigned, content = _results(_c.hpt_grant, place._h, _view(grantor.authority), _view(grantee), since, until)
    return _result(_c.hpt_signed, _view(unsigned), _view(grantor.prove(place, GRANT, content)))


class Grant(NamedTuple):
    """What a grant says."""

    grantor: bytes
    grantee: bytes
    since: int
    until: int
    epoch: int

    @staticmethod
    def read(grant):
        """This does not check the grant. See `Place.check_grant`."""
        grantor, grantee, numbers = _Bytes(), _Bytes(), [c_uint64() for _ in range(3)]
        _c.hpt_grant_read(_view(grant), byref(grantor), byref(grantee), *[byref(n) for n in numbers])
        return Grant(_bytes(grantor), _bytes(grantee), *[n.value for n in numbers])


def granted_proof(place, grant, proof, recorded=False):
    """The proof of the grantee and the grant together are a proof of the grantor. With `recorded`, the result is short, because
    it does not contain the grant, but it convinces only places that have recorded the grant."""
    return _result(_c.hpt_granted_proof, place._h, _view(grant), recorded, _view(proof))


class Granted:
    """A signer that got a grant, and signs for the grantor. For `recorded`, see `granted_proof`."""

    def __init__(self, grant, signer, recorded=False):
        self._grant, self._signer, self._recorded = grant, signer, recorded
        self.authority, grantee, *_ = Grant.read(grant)
        if grantee != signer.authority:
            raise Refused(Reason.OTHER_KEY)

    def prove(self, place, kind, content):
        return granted_proof(place, self._grant, self._signer.prove(place, kind, content), self._recorded)


def revocation(place, author, frame):
    """The signer `author` ends a grant that it signed, or a stream. `frame` is the grant, or the first frame of the stream. The
    result is for `Place.revoke`."""
    unsigned, request = _results(_c.hpt_revocation, place._h, _view(author.authority), _view(frame))
    return _result(_c.hpt_signed, _view(unsigned), _view(author.prove(place, REVOKE, request)))


def revocation_of_all(place, author):
    """The signer `author` ends every grant and every stream that it signed so far. The result is for `Place.revoke`.

    Single messages that it signed go on to count: whoever does not want that has to stop trusting the author.

    Give the result to the place of the author as well, and let that one have a store. Otherwise the author goes on to make
    grants and streams that all others refuse with `Reason.OLD_EPOCH`."""
    unsigned, request = _results(_c.hpt_revocation_of_all, place._h, _view(author.authority))
    return _result(_c.hpt_signed, _view(unsigned), _view(author.prove(place, REVOKE_ALL, request)))


def revocation_author(revocation):
    """Whose revocation this is. This does not check it."""
    return _result(_c.hpt_revocation_author, _view(revocation))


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


# ---- Streams ----


class Invitation(_Handle):
    """A reader asks for a stream. Send `frame` to the source.

    `offers` are pairs of a seal and a key agreement, the best one first. With none, there is no key, and nothing is encrypted.
    Nobody encrypts for a reader that does not say who it is. The invitation counts until `until`, or for ten minutes: the clock
    of the source may be ahead.
    """

    _what = "invitation"

    def __init__(self, place, me=None, until=None, offers=((AES_256_GCM, X_WING),)):
        h, content = c_void_p(), _Bytes()
        until = place.time + 600 if until is None else until
        name, pairs = _view(me.authority if me else b""), (_Offer * len(offers))(*[_Offer(*o) for o in offers])
        _c.hpt_invitation_new(place._h, name, until, pairs, len(offers), byref(h), byref(content))
        self._h, content = h.value, _bytes(content)
        proof = me.prove(place, INVITE, content) if me else b""
        self.frame = _result(_c.hpt_invitation_frame, self._h, _view(proof))


class Answer(_Handle):
    """The source checked an invitation and agreed on a key. Look whether `reader` is welcome before you go on. An answer is for
    one stream."""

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

    Afterwards, `stream` is what the stream is known by, `until` the last second in which it counts, which is not after the end of
    a grant that was used to open it, and `encrypted` says whether messages are encrypted.
    """

    _what = "source"

    def __init__(self, place, author, until, *, order=EVERY, window=1000, audience=b"", label=b"", signer=b"", since=0,
                 introduce=False, answer=None):
        draft, h, content, frame = c_void_p(), c_void_p(), _Bytes(), _Bytes()
        numbers, times = (_whole(order, 8), introduce, _whole(window, 32)), (_whole(since, 63), _whole(until, 63))
        terms = _Terms(*numbers, _view(audience), _view(label), _view(signer), *times)
        taken = answer._give() if answer else None
        _c.hpt_draft_new(place._h, _view(author.authority), byref(terms), taken, byref(draft), byref(content))
        try:
            proof = author.prove(place, OPEN, _bytes(content))
        except BaseException:
            _c.hpt_draft_free(draft)
            raise
        _c.hpt_source_new(draft, _view(proof), byref(h), byref(frame))
        self._h, self._place, self.frame = h.value, place, _bytes(frame)
        stream, end, encrypted = _Bytes(), c_uint64(), c_uint8()
        _c.hpt_source_about(self._h, byref(stream), byref(end), byref(encrypted))
        self.stream, self.until, self.encrypted = _bytes(stream), end.value, encrypted.value == 1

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
        that were added. These may be lost or change places, but each of them needs the checkpoint: it is best sent several
        times. `last`: nothing follows. If this raises an error, the messages wait again."""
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
        """The second half of `checkpoint`: the frames to send. This refuses a proof that no reader would accept. Then call it
        again with the right one, or `put_back`."""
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

    Afterwards, `stream` is what the stream is known by, `signers` are the keys that signed the opening, as in `Signers`, `until`
    is the last second in which the stream counts, which is not after the end of a grant that was used to open it, and
    `encrypted` says whether messages are encrypted.
    """

    _what = "reader"

    def __init__(self, place, author, frame, *, author_id=b"", me=b"", invitation=None, window=1 << 20, keep=0):
        h = c_void_p()
        names, numbers = (_view(author or b""), _view(author_id), _view(me)), (_whole(window, 32), _whole(keep, 32))
        expect = _Expect(*names, invitation and invitation._h, *numbers)
        _c.hpt_reader_new(place._h, byref(expect), _view(frame), byref(h))
        self._h = h.value
        about, until, encrypted = [_Bytes() for _ in range(4)], c_uint64(), c_uint8()
        _c.hpt_reader_about(self._h, *[byref(b) for b in about], byref(until), byref(encrypted))
        self.author, self.stream, self.label, signers = [_bytes(b) for b in about]
        self.signers, self.until, self.encrypted = _split(signers), until.value, encrypted.value == 1

    def take(self, frame):
        """What a frame brings."""
        e, buffer = _Event(), ctypes.create_string_buffer(bytes(frame), max(len(frame), 1))
        _c.hpt_reader_take(self._h, buffer, len(frame), byref(e))
        return Event(e.kind, e.position, buffer.raw[e.offset:e.offset + e.length])

    def settle(self):
        """Check the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is not
        genuine, this raises `Refused`, but the others count all the same."""
        _c.hpt_reader_settle(self._h)

    @property
    def proven(self):
        """In a stream in order, all messages below this position are proven by a signature."""
        return _c.hpt_reader_proven(self._h)

    @property
    def ended(self):
        """The sender said that nothing follows. If it said so with a checkpoint, `settle` has checked it."""
        return _c.hpt_reader_ended(self._h) == 1

    def evidence(self, position, frame=b""):
        """Something that proves one message to others. The checkpoint that covers it has to be among those that are kept. `frame`
        is needed for streams for everybody in any order."""
        return _result(_c.hpt_reader_evidence, self._h, position, _view(frame))