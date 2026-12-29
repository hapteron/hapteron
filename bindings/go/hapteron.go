// Package hapteron proves who said something, with few post-quantum signatures: one signature can cover many
// statements, and in a stream the messages between two signatures are proven by tags or hashes.
//
//	place, _ := hapteron.NewPlace("example", hapteron.SHA256, "")
//	key, _ := hapteron.GenerateKey(hapteron.MLDSA65)
//	proof, _ := key.Prove(place, hapteron.KindMessage, []byte("hello"))
//	err := place.Verify(key.Authority(), hapteron.KindMessage, []byte("hello"), proof)
//
// All times count in whole seconds. What the zero time means is said where it is allowed. Any other time before 1970 is
// refused with [Argument].
//
// This calls the C interface through cgo. bindings/build.sh puts the library where this package looks for it.
//
// A Place and a Key can be used by many goroutines at once. Everything else belongs to one at a time. What the library
// keeps is released when Go has no use for it any more. Close does it earlier: nobody may be using the object then, and
// what is done with it afterwards is refused with [Argument].
package hapteron

/*
#cgo CFLAGS: -I${SRCDIR}/lib
#cgo LDFLAGS: ${SRCDIR}/lib/libhapteron_c.a
#cgo darwin LDFLAGS: -framework Security -framework CoreFoundation
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include <stdlib.h>
#include "hapteron.h"

// These two are in check.go. A cgo.Handle is a number and not a pointer, so C has to convert it.
extern int32_t hapteronCheck(uintptr_t, uint8_t *, size_t, uint8_t *, size_t, uint8_t *, size_t);
extern void hapteronRelease(uintptr_t);
static int32_t check(void *context, const uint8_t *key, size_t key_length, const uint8_t *digest, size_t digest_length,
                     const uint8_t *signature, size_t signature_length) {
	return hapteronCheck((uintptr_t)context, (uint8_t *)key, key_length, (uint8_t *)digest, digest_length,
	                     (uint8_t *)signature, signature_length);
}
static void release(void *context) { hapteronRelease((uintptr_t)context); }
static int32_t with_signature(hpt_place *place, int32_t algorithm, uintptr_t context) {
	return hpt_place_with_signature(place, algorithm, check, (void *)context, release);
}
*/
import "C"

import (
	"bytes"
	"math"
	"runtime"
	"runtime/cgo"
	"sync/atomic"
	"time"
	"unsafe"
)

// An Algorithm is known by its number.
type Algorithm int32

const (
	SHA256           Algorithm = C.HPT_SHA_256
	SHA384           Algorithm = C.HPT_SHA_384
	SHA512           Algorithm = C.HPT_SHA_512
	MLDSA44          Algorithm = C.HPT_ML_DSA_44
	MLDSA65          Algorithm = C.HPT_ML_DSA_65
	MLDSA87          Algorithm = C.HPT_ML_DSA_87
	SLHDSASHA2128s   Algorithm = C.HPT_SLH_DSA_SHA2_128S
	Ed25519          Algorithm = C.HPT_ED25519
	P256             Algorithm = C.HPT_P256
	HMACSHA256       Algorithm = C.HPT_HMAC_SHA_256
	AES256GMAC       Algorithm = C.HPT_AES_256_GMAC
	AES256GCM        Algorithm = C.HPT_AES_256_GCM
	ChaCha20Poly1305 Algorithm = C.HPT_CHACHA20_POLY1305
	MLKEM768         Algorithm = C.HPT_ML_KEM_768
	MLKEM1024        Algorithm = C.HPT_ML_KEM_1024
	XWing            Algorithm = C.HPT_X_WING
)

// A Kind says what a statement is about. An application signs KindMessage, the other kinds belong to this package.
type Kind uint8

const (
	KindGrant      Kind = C.HPT_GRANT
	KindRevoke     Kind = C.HPT_REVOKE
	KindRevokeAll  Kind = C.HPT_REVOKE_ALL
	KindMessage    Kind = C.HPT_MESSAGE
	KindInvite     Kind = C.HPT_INVITE
	KindOpen       Kind = C.HPT_OPEN
	KindCheckpoint Kind = C.HPT_CHECKPOINT
	KindList       Kind = C.HPT_LIST
)

// Refused is the error for every answer that is no. The numbers never change. bindings/README.md says what to do about
// each of them.
type Refused int32

const (
	Malformed        Refused = C.HPT_R_MALFORMED
	TooLong          Refused = C.HPT_R_TOO_LONG
	TooDeep          Refused = C.HPT_R_TOO_DEEP
	UnknownModule    Refused = C.HPT_R_UNKNOWN_MODULE
	WrongForm        Refused = C.HPT_R_WRONG_FORM
	BadKey           Refused = C.HPT_R_BAD_KEY
	BadSignature     Refused = C.HPT_R_BAD_SIGNATURE
	NotAllowed       Refused = C.HPT_R_NOT_ALLOWED
	TooFew           Refused = C.HPT_R_TOO_FEW
	NotInList        Refused = C.HPT_R_NOT_IN_LIST
	UnknownAuthority Refused = C.HPT_R_UNKNOWN_AUTHORITY
	NotDirect        Refused = C.HPT_R_NOT_DIRECT
	NotNow           Refused = C.HPT_R_NOT_NOW
	Revoked          Refused = C.HPT_R_REVOKED
	NotRecorded      Refused = C.HPT_R_NOT_RECORDED
	OtherAuthor      Refused = C.HPT_R_OTHER_AUTHOR
	OtherReader      Refused = C.HPT_R_OTHER_READER
	OtherInvitation  Refused = C.HPT_R_OTHER_INVITATION
	OldEpoch         Refused = C.HPT_R_OLD_EPOCH
	OtherStream      Refused = C.HPT_R_OTHER_STREAM
	NoKey            Refused = C.HPT_R_NO_KEY
	Anonymous        Refused = C.HPT_R_ANONYMOUS
	WindowTooLarge   Refused = C.HPT_R_WINDOW_TOO_LARGE
	NotThisKind      Refused = C.HPT_R_NOT_THIS_KIND
	NewEpoch         Refused = C.HPT_R_NEW_EPOCH
	BadTag           Refused = C.HPT_R_BAD_TAG
	OutOfOrder       Refused = C.HPT_R_OUT_OF_ORDER
	Repeated         Refused = C.HPT_R_REPEATED
	Ended            Refused = C.HPT_R_ENDED
	OtherHistory     Refused = C.HPT_R_OTHER_HISTORY
	NoCheckpoint     Refused = C.HPT_R_NO_CHECKPOINT
	CheckpointDue    Refused = C.HPT_R_CHECKPOINT_DUE
	NothingNew       Refused = C.HPT_R_NOTHING_NEW
	TooLate          Refused = C.HPT_R_TOO_LATE
	NotSigned        Refused = C.HPT_R_NOT_SIGNED
	NoSpace          Refused = C.HPT_R_NO_SPACE
	Busy             Refused = C.HPT_R_BUSY
	Gone             Refused = C.HPT_R_GONE
	OtherPlace       Refused = C.HPT_R_OTHER_PLACE
	OtherKey         Refused = C.HPT_R_OTHER_KEY
	Unexpected       Refused = C.HPT_R_UNEXPECTED
	File             Refused = C.HPT_R_FILE
	Argument         Refused = C.HPT_R_ARGUMENT
)

func (r Refused) Error() string { return C.GoString(C.hpt_reason(C.int32_t(r))) }

func refused(code C.int32_t) error {
	if code == 0 {
		return nil
	}
	return Refused(code)
}

// view is what C sees of a slice. An empty slice can still point to something, for example message[:0]. That pointer is
// left out: nobody needs it, and cgo ends the program if it finds it in memory for C and it is not pinned.
func view(b []byte) C.hpt_view {
	if len(b) == 0 {
		return C.hpt_view{}
	}
	return C.hpt_view{data: (*C.uint8_t)(unsafe.SliceData(b)), length: C.size_t(len(b))}
}

// views is an array for C. The pinner has to be unpinned after the call.
func views(all [][]byte, pin *runtime.Pinner) (*C.hpt_view, C.size_t) {
	v := make([]C.hpt_view, len(all))
	for i, b := range all {
		v[i] = pinned(b, pin)
	}
	return unsafe.SliceData(v), C.size_t(len(v))
}

// pinned is a view that may lie inside a structure.
func pinned(b []byte, pin *runtime.Pinner) C.hpt_view {
	if len(b) > 0 {
		pin.Pin(unsafe.SliceData(b))
	}
	return view(b)
}

// copied also works for more than 2 GB, and C.GoBytes does not.
func copied(data *C.uint8_t, length C.size_t) []byte {
	return bytes.Clone(unsafe.Slice((*byte)(data), length))
}

func take(b C.hpt_bytes) []byte {
	defer C.hpt_release(b)
	return copied(b.data, b.length)
}

// split separates byte strings that have their length in three bytes in front of them.
func split(joined []byte) [][]byte {
	var all [][]byte
	for len(joined) > 0 {
		end := 3 + (int(joined[0])<<16 | int(joined[1])<<8 | int(joined[2]))
		all, joined = append(all, joined[3:end:end]), joined[end:]
	}
	return all
}

func result(call func(out *C.hpt_bytes) C.int32_t) ([]byte, error) {
	var out C.hpt_bytes
	if err := refused(call(&out)); err != nil {
		return nil, err
	}
	return take(out), nil
}

func results(count int, call func(out *C.hpt_bytes) C.int32_t) ([][]byte, error) {
	out := make([]C.hpt_bytes, count)
	if err := refused(call(unsafe.SliceData(out))); err != nil {
		return nil, err
	}
	all := make([][]byte, count)
	for i, b := range out {
		all[i] = take(b)
	}
	return all, nil
}

// give empties a handle, because the library takes its content over or releases it. The library refuses an empty
// handle. This is one step, so that only one of several goroutines gets the content.
func give[P any](handle *P, cleanup runtime.Cleanup) P {
	cleanup.Stop()
	content := atomic.SwapPointer((*unsafe.Pointer)(unsafe.Pointer(handle)), nil)
	return *(*P)(unsafe.Pointer(&content))
}

// seconds makes a number of 2^63 or more out of a time before 1970. The library refuses that.
func seconds(t time.Time) C.uint64_t {
	if t.IsZero() {
		return 0
	}
	return C.uint64_t(t.Unix())
}

// moment is the opposite of seconds. What comes after the last time that Go can compare with others becomes that time.
func moment(seconds C.uint64_t) time.Time {
	const last = math.MaxInt64 - 62_135_596_800 // Go counts from the year 1
	return time.Unix(int64(min(seconds, last)), 0)
}

func number(yes bool) C.uint8_t {
	if yes {
		return 1
	}
	return 0
}

// ---- Frames ----

// A FrameType says what a frame is for.
type FrameType uint16

const (
	FrameInvitation FrameType = C.HPT_FRAME_INVITATION
	FrameOpening    FrameType = C.HPT_FRAME_OPENING
	FrameMessage    FrameType = C.HPT_FRAME_MESSAGE
	FrameCheckpoint FrameType = C.HPT_FRAME_CHECKPOINT
	FrameEvidence   FrameType = C.HPT_FRAME_EVIDENCE
	FrameGrant      FrameType = C.HPT_FRAME_GRANT
	FrameRevocation FrameType = C.HPT_FRAME_REVOCATION
)

// A Header says what a frame is. Only messages and checkpoints have more than a length and a type.
type Header struct {
	// Length is how many bytes the whole frame has, or 0 if fewer than 8 bytes of it are there.
	Length uint32
	Type   FrameType
	// Last means that nothing follows.
	Last bool
	// Stream has the first bytes of [Reader.Stream].
	Stream [8]byte
	// Position is that of the message, or of the first message that the checkpoint covers.
	Position uint64
}

// ReadHeader says what the next frame is. The data may end before the frame does, or go on after it: Length says how to
// take the frame out of what arrives over a connection. Stream and Position need the first 24 bytes. This checks
// nothing.
func ReadHeader(data []byte) (Header, error) {
	var h C.hpt_header
	if err := refused(C.hpt_frame(view(data), &h)); err != nil {
		return Header{}, err
	}
	header := Header{Length: uint32(h.length), Type: FrameType(h._type), Last: h.last == 1, Position: uint64(h.position)}
	for i, b := range h.stream {
		header.Stream[i] = byte(b)
	}
	return header, nil
}

// ---- Where statements count ----

// A Place is where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one
// domain does not count in another.
type Place struct {
	h       *C.hpt_place
	cleanup runtime.Cleanup
}

// NewPlace makes a place. The hash is usually SHA256. The store is a file that remembers grants and revocations.
// Several programs can use the same file at the same time. What one of them writes, the others know a tenth of a second
// later. Without a name, they are remembered in memory only.
func NewPlace(domain string, hash Algorithm, store string) (*Place, error) {
	var file *C.char
	if store != "" {
		file = C.CString(store)
		defer C.free(unsafe.Pointer(file))
	}
	p := &Place{}
	if err := refused(C.hpt_place_new(view([]byte(domain)), C.int32_t(hash), file, &p.h)); err != nil {
		return nil, err
	}
	p.cleanup = runtime.AddCleanup(p, func(h *C.hpt_place) { C.hpt_place_free(h) }, p.h)
	return p, nil
}

// Close releases the place.
func (p *Place) Close() { C.hpt_place_free(give(&p.h, p.cleanup)) }

// Time is the time that the place uses: that of the clock, unless another one was set.
func (p *Place) Time() time.Time {
	defer runtime.KeepAlive(p)
	return moment(C.hpt_place_time(p.h))
}

// SetTime makes the place use this time instead of the clock. The zero time goes back to the clock, and so does the
// first second of 1970.
func (p *Place) SetTime(now time.Time) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_place_set_time(p.h, seconds(now)))
}

// Without takes an algorithm out of use. Call this before the place is used for anything else.
func (p *Place) Without(algorithm Algorithm) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_place_without(p.h, C.int32_t(algorithm)))
}

// WithSignature adds a signature algorithm that the library does not have. The function says whether a signature of
// this digest is right, and a panic counts as a no. Many goroutines may call it at once. The number is up to you: those
// below -65536 are for private use. Call this before the place is used for anything else.
func (p *Place) WithSignature(algorithm Algorithm, check func(public, digest, signature []byte) bool) error {
	defer runtime.KeepAlive(p)
	return refused(C.with_signature(p.h, C.int32_t(algorithm), C.uintptr_t(cgo.NewHandle(check))))
}

// ID is the hash of an authority, which is always short.
func (p *Place) ID(authority []byte) ([]byte, error) {
	defer runtime.KeepAlive(p)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_id(p.h, view(authority), out) })
}

// Digest is what the signature of a key covers. For a content that arrives in pieces, see [Digester].
func (p *Place) Digest(kind Kind, content []byte) ([]byte, error) {
	defer runtime.KeepAlive(p)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_digest(p.h, C.uint8_t(kind), view(content), out) })
}

// Verify returns nil only if this authority authorised this content.
func (p *Place) Verify(authority []byte, kind Kind, content, proof []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_verify(p.h, view(authority), C.uint8_t(kind), view(content), view(proof)))
}

// Signers are those who signed.
type Signers struct {
	// Keys are the authorities of the keys, which are those of the grantee if there was a grant.
	Keys [][]byte
	// Until is the last second in which all grants in the proof count, or the zero time if there are none.
	Until time.Time
}

// VerifyDigest is the same as Verify for the digest of a content, and says who signed.
func (p *Place) VerifyDigest(authority, digest, proof []byte) (Signers, error) {
	defer runtime.KeepAlive(p)
	var keys C.hpt_bytes
	var until C.uint64_t
	code := C.hpt_verify_digest(p.h, view(authority), view(digest), view(proof), &keys, &until)
	if err := refused(code); err != nil {
		return Signers{}, err
	}
	s := Signers{Keys: split(take(keys))}
	if until != math.MaxUint64 {
		s.Until = moment(until)
	}
	return s, nil
}

// Shown is what evidence proves: the message has this position in this stream.
type Shown struct {
	Position      uint64
	Stream, Label []byte
}

// CheckEvidence returns an error unless this was a message of a stream of this author.
func (p *Place) CheckEvidence(author, message, evidence []byte) (Shown, error) {
	defer runtime.KeepAlive(p)
	var position C.uint64_t
	var stream, label C.hpt_bytes
	code := C.hpt_check_evidence(p.h, view(author), view(message), view(evidence), &position, &stream, &label)
	if err := refused(code); err != nil {
		return Shown{}, err
	}
	return Shown{uint64(position), take(stream), take(label)}, nil
}

// CheckGrant returns nil only if this grant counts now.
func (p *Place) CheckGrant(grant []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_check_grant(p.h, view(grant)))
}

// Record checks a grant, and remembers it until it ends, so that proofs need not contain it. See [GrantedAndRecorded].
// Anybody can make grants, so look at the grantor first if this one comes from a stranger.
func (p *Place) Record(grant []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_record(p.h, view(grant)))
}

// Revoke checks a revocation, and remembers it for good. It counts only where this was called, so every place needs it.
// It does no harm if it arrives twice or late. See [Revocation] and [RevocationOfAll].
//
// Anybody can revoke what they signed themselves, so look at the [RevocationAuthor] first if this one comes from a
// stranger.
func (p *Place) Revoke(revocation []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_revoke(p.h, view(revocation)))
}

// A Digester is [Place.Digest] for a content that arrives in pieces, for example from a large file. It is an io.Writer
// for the content. Then Finish returns the digest.
type Digester struct {
	h       *C.hpt_digester
	cleanup runtime.Cleanup
}

// NewDigester begins the digest of a content.
func NewDigester(place *Place, kind Kind) (*Digester, error) {
	defer runtime.KeepAlive(place)
	d := &Digester{}
	if err := refused(C.hpt_digester_new(place.h, C.uint8_t(kind), &d.h)); err != nil {
		return nil, err
	}
	d.cleanup = runtime.AddCleanup(d, func(h *C.hpt_digester) { C.hpt_digester_free(h) }, d.h)
	return d, nil
}

// Write adds a piece.
func (d *Digester) Write(piece []byte) (int, error) {
	defer runtime.KeepAlive(d)
	if err := refused(C.hpt_digester_add(d.h, view(piece))); err != nil {
		return 0, err
	}
	return len(piece), nil
}

// Finish returns the digest. The digester is used up then.
func (d *Digester) Finish() ([]byte, error) {
	h := give(&d.h, d.cleanup)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_digester_finish(h, out) })
}

// Close releases a digester that was not finished.
func (d *Digester) Close() { C.hpt_digester_free(give(&d.h, d.cleanup)) }

// ---- Signers ----

// A Signer has an authority and makes proofs: a [Key], several signers in a [Group], or a type of your own whose key is
// somewhere else. See [AuthorityOf] and [ProofOf] for that.
type Signer interface {
	Authority() []byte
	Prove(place *Place, kind Kind, content []byte) ([]byte, error)
}

// A Key is a private key that the library holds.
type Key struct {
	h         *C.hpt_key
	authority []byte
	cleanup   runtime.Cleanup
}

func newKey(call func(out **C.hpt_key) C.int32_t) (*Key, error) {
	var h *C.hpt_key
	if err := refused(call(&h)); err != nil {
		return nil, err
	}
	k := &Key{h: h}
	k.cleanup = runtime.AddCleanup(k, func(h *C.hpt_key) { C.hpt_key_free(h) }, h)
	var err error
	k.authority, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_key_authority(h, out) })
	return k, err
}

// NewPrivateKey makes a private key, to keep in a safe place.
func NewPrivateKey(algorithm Algorithm) ([]byte, error) {
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_keygen(C.int32_t(algorithm), out) })
}

// NewKey is for a private key from [NewPrivateKey].
func NewKey(algorithm Algorithm, private []byte) (*Key, error) {
	return newKey(func(out **C.hpt_key) C.int32_t { return C.hpt_key_new(C.int32_t(algorithm), view(private), out) })
}

// GenerateKey makes a key that is gone when the program ends.
func GenerateKey(algorithm Algorithm) (*Key, error) {
	private, err := NewPrivateKey(algorithm)
	if err != nil {
		return nil, err
	}
	return NewKey(algorithm, private)
}

// OpenKey is the key in a file that "hapteron keygen" made.
func OpenKey(path string) (*Key, error) {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	return newKey(func(out **C.hpt_key) C.int32_t { return C.hpt_key_open(p, out) })
}

// RemoteKey is a key that a hapterond keeps in another process. That hapterond works for one domain, and refuses to
// sign for another one. Statements that wait at the same time share a signature, and their proofs are lists.
func RemoteKey(socket, name string) (*Key, error) { return remoteKey(socket, name, false) }

// RemoteKeyAlone is the same, but every proof has a signature of its own. Some verifiers cannot check lists, for
// example contracts on a blockchain.
func RemoteKeyAlone(socket, name string) (*Key, error) { return remoteKey(socket, name, true) }

func remoteKey(socket, name string, alone bool) (*Key, error) {
	s, n := C.CString(socket), C.CString(name)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(n))
	return newKey(func(out **C.hpt_key) C.int32_t { return C.hpt_key_remote(s, n, number(alone), out) })
}

// Shared is for many goroutines: what they want to have signed for this place at the same time shares a signature. At
// most this many statements wait. This takes the key over.
func (k *Key) Shared(place *Place, most int) (*Key, error) {
	if most < 0 {
		return nil, Argument
	}
	defer runtime.KeepAlive(place)
	inner := give(&k.h, k.cleanup)
	return newKey(func(out **C.hpt_key) C.int32_t { return C.hpt_key_shared(place.h, inner, C.size_t(most), out) })
}

// Close releases the key.
func (k *Key) Close() { C.hpt_key_free(give(&k.h, k.cleanup)) }

// Authority is what others need to check the proofs of this key.
func (k *Key) Authority() []byte { return k.authority }

// Prove makes the proof that this authority authorises this content.
func (k *Key) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	defer runtime.KeepAlive(k)
	defer runtime.KeepAlive(place)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_key_prove(place.h, k.h, C.uint8_t(kind), view(content), out)
	})
}

// ProveDigest is the same for the digest of a content. It is not for remote and shared keys, because these need the
// content.
func (k *Key) ProveDigest(digest []byte) ([]byte, error) {
	defer runtime.KeepAlive(k)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_key_prove_digest(k.h, view(digest), out) })
}

// AuthorityOf is the authority of a key that something else keeps.
func AuthorityOf(algorithm Algorithm, public []byte) ([]byte, error) {
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_authority(C.int32_t(algorithm), view(public), out) })
}

// ProofOf is the proof that a signature of [Place.Digest] makes.
func ProofOf(signature []byte) ([]byte, error) {
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_proof(view(signature), out) })
}

// Threshold is the authority of at least so many of these authorities.
func Threshold(need int, members ...[]byte) ([]byte, error) {
	if uint64(need) > math.MaxUint32 { // a negative number is larger than that, too
		return nil, Argument
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	v, n := views(members, &pin)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_threshold(C.uint32_t(need), v, n, out) })
}

// Absent is the authority of a member of a [Group] that does not take part.
type Absent []byte

// Authority says who does not take part.
func (a Absent) Authority() []byte { return a }

// Prove makes no proof.
func (a Absent) Prove(*Place, Kind, []byte) ([]byte, error) { return nil, nil }

type group struct {
	authority []byte
	members   []Signer
}

// Group is a signer for at least so many of these together. Use [Absent] for a member that does not take part.
func Group(need int, members ...Signer) (Signer, error) {
	names := make([][]byte, len(members))
	for i, m := range members {
		names[i] = m.Authority()
	}
	authority, err := Threshold(need, names...)
	return &group{authority, members}, err
}

func (g *group) Authority() []byte { return g.authority }

func (g *group) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	parts := make([][]byte, len(g.members))
	for i, m := range g.members {
		var err error
		if parts[i], err = m.Prove(place, kind, content); err != nil {
			return nil, err
		}
	}
	var pin runtime.Pinner
	defer pin.Unpin()
	v, n := views(parts, &pin)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_threshold_proof(v, n, out) })
}

type limited struct {
	authority []byte
	signer    Signer
}

// Limited is a signer for only one kind of statement in one place.
func Limited(place *Place, kind Kind, signer Signer) (Signer, error) {
	defer runtime.KeepAlive(place)
	authority, err := result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_limited(place.h, C.uint8_t(kind), view(signer.Authority()), out)
	})
	return &limited{authority, signer}, err
}

func (l *limited) Authority() []byte { return l.authority }

func (l *limited) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	proof, err := l.signer.Prove(place, kind, content)
	if err != nil {
		return nil, err
	}
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_limited_proof(view(content), view(proof), out) })
}

// ProveAll makes proofs for many statements of one kind, with one signature if possible.
func ProveAll(place *Place, signer Signer, kind Kind, contents [][]byte) ([][]byte, error) {
	defer runtime.KeepAlive(place)
	var pin runtime.Pinner
	defer pin.Unpin()
	v, n := views(contents, &pin)
	if k, ok := signer.(*Key); ok {
		defer runtime.KeepAlive(k)
		return results(len(contents), func(out *C.hpt_bytes) C.int32_t {
			return C.hpt_key_prove_all(place.h, k.h, C.uint8_t(kind), v, n, out)
		})
	}
	if len(contents) < 2 {
		proofs := make([][]byte, len(contents))
		for i, c := range contents {
			var err error
			if proofs[i], err = signer.Prove(place, kind, c); err != nil {
				return nil, err
			}
		}
		return proofs, nil
	}
	list, err := result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_list(place.h, C.uint8_t(kind), v, n, out) })
	if err != nil {
		return nil, err
	}
	proof, err := signer.Prove(place, KindList, list)
	if err != nil {
		return nil, err
	}
	return results(len(contents), func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_list_proofs(place.h, C.uint8_t(kind), v, n, view(proof), out)
	})
}

// ---- Grants and revocations. Each of them is one byte string, to be stored and sent ----

// signed is a grant or a revocation with the proof of its author. The call makes one without a proof, and the content
// that the author has to sign.
func signed(place *Place, author Signer, kind Kind, call func(frame, content *C.hpt_bytes) C.int32_t) ([]byte, error) {
	defer runtime.KeepAlive(place)
	var frame, content C.hpt_bytes
	if err := refused(call(&frame, &content)); err != nil {
		return nil, err
	}
	unsigned := take(frame)
	proof, err := author.Prove(place, kind, take(content))
	if err != nil {
		return nil, err
	}
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_signed(view(unsigned), view(proof), out) })
}

// NewGrant lets the authority grantee sign for the grantor, from one second to another, both included. Let the grant
// begin some minutes ago, because clocks differ, or with the zero time: then it has no beginning. The result is a byte
// string, to be stored and sent.
func NewGrant(place *Place, grantor Signer, grantee []byte, since, until time.Time) ([]byte, error) {
	return signed(place, grantor, KindGrant, func(grant, content *C.hpt_bytes) C.int32_t {
		from, to := seconds(since), seconds(until)
		return C.hpt_grant(place.h, view(grantor.Authority()), view(grantee), from, to, grant, content)
	})
}

// Grant is what a grant says: the grantor lets the grantee sign for it, from Since to Until, both included. Epoch is
// how often the grantor had ended everything before.
type Grant struct {
	Grantor, Grantee []byte
	Since, Until     time.Time
	Epoch            uint64
}

// ReadGrant does not check the grant. See [Place.CheckGrant].
func ReadGrant(grant []byte) (Grant, error) {
	var grantor, grantee C.hpt_bytes
	var since, until, epoch C.uint64_t
	if err := refused(C.hpt_grant_read(view(grant), &grantor, &grantee, &since, &until, &epoch)); err != nil {
		return Grant{}, err
	}
	return Grant{take(grantor), take(grantee), moment(since), moment(until), uint64(epoch)}, nil
}

// GrantedProof makes a proof of the grantor out of the proof of the grantee and the grant. If recorded is true, it is
// short, because it does not contain the grant, but it convinces only places that have recorded the grant.
func GrantedProof(place *Place, grant, proof []byte, recorded bool) ([]byte, error) {
	defer runtime.KeepAlive(place)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_granted_proof(place.h, view(grant), number(recorded), view(proof), out)
	})
}

type granted struct {
	grantor, grant []byte
	signer         Signer
	recorded       bool
}

// Granted is a signer that got a grant, and signs for the grantor. A grant for another key is refused with [OtherKey].
func Granted(grant []byte, signer Signer) (Signer, error) { return newGranted(grant, signer, false) }

// GrantedAndRecorded is the same with short proofs. They convince only places that have recorded the grant.
func GrantedAndRecorded(grant []byte, signer Signer) (Signer, error) {
	return newGranted(grant, signer, true)
}

func newGranted(grant []byte, signer Signer, recorded bool) (Signer, error) {
	g, err := ReadGrant(grant)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(g.Grantee, signer.Authority()) {
		return nil, OtherKey
	}
	return &granted{g.Grantor, bytes.Clone(grant), signer, recorded}, nil
}

func (g *granted) Authority() []byte { return g.grantor }

func (g *granted) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	proof, err := g.signer.Prove(place, kind, content)
	if err != nil {
		return nil, err
	}
	return GrantedProof(place, g.grant, proof, g.recorded)
}

// Revocation ends a grant that the author signed, or a stream. The frame is the grant, or the first frame of the
// stream. The result is for [Place.Revoke].
func Revocation(place *Place, author Signer, frame []byte) ([]byte, error) {
	return signed(place, author, KindRevoke, func(revocation, request *C.hpt_bytes) C.int32_t {
		return C.hpt_revocation(place.h, view(author.Authority()), view(frame), revocation, request)
	})
}

// RevocationOfAll ends every grant and every stream that the author signed so far. The result is for [Place.Revoke].
//
// Single messages that the author signed go on to count: whoever does not want that has to stop trusting the author.
//
// Give the result to the place of the author as well, and let that one have a store. Otherwise the author goes on to
// make grants and streams that all others refuse with [OldEpoch].
func RevocationOfAll(place *Place, author Signer) ([]byte, error) {
	return signed(place, author, KindRevokeAll, func(revocation, request *C.hpt_bytes) C.int32_t {
		return C.hpt_revocation_of_all(place.h, view(author.Authority()), revocation, request)
	})
}

// RevocationAuthor says whose revocation this is. It does not check it.
func RevocationAuthor(revocation []byte) ([]byte, error) {
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_revocation_author(view(revocation), out) })
}

// ---- Streams ----

// An Offer is one way to protect the messages of a stream.
type Offer struct{ Seal, Agreement Algorithm }

// An Invitation is how a reader asks for a stream. Send Frame to the source.
type Invitation struct {
	Frame   []byte
	h       *C.hpt_invitation
	cleanup runtime.Cleanup
}

// NewInvitation asks for a stream. The invitation counts until some time. With the zero time, it counts for ten minutes
// from [Place.Time]: the clock of the source may be ahead. The best offer comes first. Without offers, it is AES256GCM
// with XWing. me may be nil, but nobody encrypts for a reader that does not say who it is.
func NewInvitation(place *Place, me Signer, until time.Time, offers ...Offer) (*Invitation, error) {
	if len(offers) == 0 {
		offers = []Offer{{AES256GCM, XWing}}
	}
	return newInvitation(place, me, until, offers)
}

// NewInvitationWithoutKey asks for a stream without a key. Nothing is encrypted: the stream is just a new one. me may
// be nil.
func NewInvitationWithoutKey(place *Place, me Signer, until time.Time) (*Invitation, error) {
	return newInvitation(place, me, until, nil)
}

func newInvitation(place *Place, me Signer, until time.Time, offers []Offer) (*Invitation, error) {
	defer runtime.KeepAlive(place)
	if until.IsZero() {
		until = place.Time().Add(10 * time.Minute)
	}
	var name, proof []byte
	if me != nil {
		name = me.Authority()
	}
	pairs := make([]C.hpt_offer, len(offers))
	for i, o := range offers {
		pairs[i] = C.hpt_offer{seal: C.int32_t(o.Seal), agreement: C.int32_t(o.Agreement)}
	}
	i := &Invitation{}
	content, err := result(func(out *C.hpt_bytes) C.int32_t {
		n := C.size_t(len(pairs))
		return C.hpt_invitation_new(place.h, view(name), seconds(until), unsafe.SliceData(pairs), n, &i.h, out)
	})
	if err != nil {
		return nil, err
	}
	i.cleanup = runtime.AddCleanup(i, func(h *C.hpt_invitation) { C.hpt_invitation_free(h) }, i.h)
	if me != nil {
		if proof, err = me.Prove(place, KindInvite, content); err != nil {
			return nil, err
		}
	}
	i.Frame, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_invitation_frame(i.h, view(proof), out) })
	return i, err
}

// Close releases the invitation. It is not needed any more once the stream is open.
func (i *Invitation) Close() { C.hpt_invitation_free(give(&i.h, i.cleanup)) }

// An Answer means that the source checked an invitation and agreed on a key. It is for one stream.
type Answer struct {
	// Reader is who asked. Look whether it is welcome before you go on.
	Reader  []byte
	h       *C.hpt_answer
	cleanup runtime.Cleanup
}

// Accept checks an invitation.
func Accept(place *Place, invitation []byte) (*Answer, error) {
	defer runtime.KeepAlive(place)
	a := &Answer{}
	var err error
	a.Reader, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_accept(place.h, view(invitation), &a.h, out) })
	if err != nil {
		return nil, err
	}
	a.cleanup = runtime.AddCleanup(a, func(h *C.hpt_answer) { C.hpt_answer_free(h) }, a.h)
	return a, nil
}

// Close releases an answer that is not used, because the reader is not welcome.
func (a *Answer) Close() { C.hpt_answer_free(give(&a.h, a.cleanup)) }

// Terms describe a stream.
type Terms struct {
	// AnyOrder means that messages may be lost or arrive in any order. Otherwise all of them arrive in order.
	AnyOrder bool
	// Window is how many messages may wait for a checkpoint. 0: there are no checkpoints.
	Window uint32
	// Audience is the only authority that may read. An invitation decides this if there is one.
	Audience []byte
	// Label is for the application.
	Label []byte
	// CheckpointSigner is another authority that signs the checkpoints.
	CheckpointSigner []byte
	// The stream counts from Since to Until, both included. With the zero time as Since, it has no beginning.
	Since, Until time.Time
	// Introduce sends the authority of the author along, for readers that know only its hash.
	Introduce bool
	// Answer is for the reader that asked for the stream. A second stream with the same one is refused with [Argument].
	Answer *Answer
}

// A Source is the sending side of a stream.
type Source struct {
	// Frame is the first one to send. [Revocation] needs it to end the stream.
	Frame []byte
	// Stream is what the stream is known by.
	Stream []byte
	// Until is the last second in which the stream counts. It is not after the end of a grant that was used to open it.
	Until time.Time
	// Encrypted says whether messages are encrypted.
	Encrypted bool
	place     *Place
	h         *C.hpt_source
	cleanup   runtime.Cleanup
}

// Open opens a stream. The answer in the terms is used up, even if this fails.
func Open(place *Place, author Signer, t Terms) (*Source, error) {
	defer runtime.KeepAlive(place)
	var pin runtime.Pinner
	defer pin.Unpin()
	terms := C.hpt_terms{
		introduce: number(t.Introduce), window: C.uint32_t(t.Window), audience: pinned(t.Audience, &pin),
		label: pinned(t.Label, &pin), signer: pinned(t.CheckpointSigner, &pin),
		since: seconds(t.Since), until: seconds(t.Until),
	}
	if t.AnyOrder {
		terms.order = C.HPT_ANY
	}
	var answer *C.hpt_answer
	if t.Answer != nil {
		if answer = give(&t.Answer.h, t.Answer.cleanup); answer == nil {
			return nil, Argument // for the library, there would be no answer, and so no key
		}
	}
	s := &Source{place: place}
	var draft *C.hpt_draft
	content, err := result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_draft_new(place.h, view(author.Authority()), &terms, answer, &draft, out)
	})
	if err != nil {
		return nil, err
	}
	proof, err := author.Prove(place, KindOpen, content)
	if err != nil {
		C.hpt_draft_free(draft)
		return nil, err
	}
	s.Frame, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_new(draft, view(proof), &s.h, out) })
	if err != nil {
		return nil, err
	}
	s.cleanup = runtime.AddCleanup(s, func(h *C.hpt_source) { C.hpt_source_free(h) }, s.h)
	var stream C.hpt_bytes
	var until C.uint64_t
	var encrypted C.uint8_t
	if err := refused(C.hpt_source_about(s.h, &stream, &until, &encrypted)); err != nil {
		return nil, err
	}
	s.Stream, s.Until, s.Encrypted = take(stream), moment(until), encrypted == 1
	return s, nil
}

// Close releases the source. It says nothing to the reader: see [Source.End] and [Source.Checkpoint].
func (s *Source) Close() { C.hpt_source_free(give(&s.h, s.cleanup)) }

// Room is how many messages fit before a checkpoint has to be sent.
func (s *Source) Room() uint64 {
	defer runtime.KeepAlive(s)
	return uint64(C.hpt_source_room(s.h))
}

// Data appends the frame for a message to a buffer, which may be nil. The message may be in the same buffer. This is
// not for streams for everybody in any order.
func (s *Source) Data(buffer, message []byte) ([]byte, error) {
	defer runtime.KeepAlive(s)
	begin, need := len(buffer), len(message)+int(C.hpt_source_overhead(s.h))
	if cap(buffer)-begin < need {
		buffer = append(make([]byte, 0, begin+need), buffer...)
	}
	room := buffer[begin:cap(buffer)]
	var n C.size_t
	out := (*C.uint8_t)(unsafe.SliceData(room))
	if err := refused(C.hpt_source_data(s.h, view(message), out, C.size_t(len(room)), &n)); err != nil {
		return buffer, err
	}
	return buffer[:begin+int(n)], nil
}

// Add is for streams for everybody in any order: the message can be sent after the next checkpoint.
func (s *Source) Add(message []byte) error {
	defer runtime.KeepAlive(s)
	return refused(C.hpt_source_add(s.h, view(message)))
}

// Checkpoint makes one signature for everything since the last time. The first frame is the checkpoint, the others are
// the messages that were added. These may be lost or change places, but each of them needs the checkpoint: it is best
// sent several times. last: nothing follows. If this fails, the messages wait again.
func (s *Source) Checkpoint(signer Signer, last bool) ([][]byte, error) {
	content, err := s.Cut(last)
	if err != nil {
		return nil, err
	}
	proof, err := signer.Prove(s.place, KindCheckpoint, content)
	if err == nil {
		var frames [][]byte
		if frames, err = s.Confirm(proof); err == nil {
			return frames, nil
		}
	}
	if back := s.PutBack(); back != nil {
		return nil, back
	}
	return nil, err
}

// Cut is the first half of [Source.Checkpoint]: the content of the statement KindCheckpoint that has to be signed. The
// stream can go on in the meantime.
func (s *Source) Cut(last bool) ([]byte, error) {
	defer runtime.KeepAlive(s)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_cut(s.h, number(last), out) })
}

// Confirm is the second half of [Source.Checkpoint]: the frames to send. It refuses a proof that no reader would
// accept. Then call it again with the right one, or [Source.PutBack].
func (s *Source) Confirm(proof []byte) ([][]byte, error) {
	defer runtime.KeepAlive(s)
	frame, err := result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_checkpoint(s.h, view(proof), out) })
	var frames [][]byte
	for err == nil && len(frame) > 0 {
		frames = append(frames, frame)
		frame, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_next(s.h, out) })
	}
	return frames, err
}

// PutBack is for a cut that nobody signed. The messages wait again.
func (s *Source) PutBack() error {
	defer runtime.KeepAlive(s)
	return refused(C.hpt_source_put_back(s.h))
}

// End is for streams with a key and without checkpoints: nothing follows.
func (s *Source) End() ([]byte, error) {
	defer runtime.KeepAlive(s)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_end(s.h, out) })
}

// Expect is what a reader wants from a stream.
type Expect struct {
	// Author is who the stream has to come from.
	Author []byte
	// AuthorID is only the hash of it, if Author is nil and the stream introduces its author.
	AuthorID []byte
	// Me is the authority of this reader.
	Me []byte
	// Invitation is the one that the stream answers.
	Invitation *Invitation
	// Window is the most messages that may wait for a checkpoint.
	Window uint32
	// Keep is how many checkpoints to keep, the newest ones, so that messages can be proven to others.
	Keep uint32
}

// A Reader is the receiving side of a stream.
type Reader struct {
	Author []byte
	// Stream is what the stream is known by.
	Stream []byte
	Label  []byte
	// Signers are the keys that signed the opening, as in [Signers].
	Signers [][]byte
	// Until is the last second in which the stream counts. It is not after the end of a grant that was used to open it.
	Until time.Time
	// Encrypted says whether messages are encrypted.
	Encrypted bool
	h         *C.hpt_reader
	cleanup   runtime.Cleanup
}

// Read begins to read a stream with its first frame.
func Read(place *Place, e Expect, frame []byte) (*Reader, error) {
	defer runtime.KeepAlive(place)
	defer runtime.KeepAlive(e.Invitation)
	var pin runtime.Pinner
	defer pin.Unpin()
	expect := C.hpt_expect{
		author: pinned(e.Author, &pin), author_id: pinned(e.AuthorID, &pin), me: pinned(e.Me, &pin),
		window: C.uint32_t(e.Window), keep: C.uint32_t(e.Keep),
	}
	if e.Invitation != nil {
		if expect.invitation = e.Invitation.h; expect.invitation == nil {
			return nil, Argument // for the library, there would be no invitation, and so no key
		}
	}
	r := &Reader{}
	if err := refused(C.hpt_reader_new(place.h, &expect, view(frame), &r.h)); err != nil {
		return nil, err
	}
	r.cleanup = runtime.AddCleanup(r, func(h *C.hpt_reader) { C.hpt_reader_free(h) }, r.h)
	var author, stream, label, signers C.hpt_bytes
	var until C.uint64_t
	var encrypted C.uint8_t
	code := C.hpt_reader_about(r.h, &author, &stream, &label, &signers, &until, &encrypted)
	if err := refused(code); err != nil {
		return nil, err
	}
	r.Author, r.Stream, r.Label, r.Signers = take(author), take(stream), take(label), split(take(signers))
	r.Until, r.Encrypted = moment(until), encrypted == 1
	return r, nil
}

// Close releases the reader.
func (r *Reader) Close() { C.hpt_reader_free(give(&r.h, r.cleanup)) }

// An EventKind says what a frame brought.
type EventKind uint8

const (
	// EventMessage is a genuine message.
	EventMessage EventKind = C.HPT_EVENT_MESSAGE
	// EventUnproven is a message that counts only once [Reader.Proven] is above its position.
	EventUnproven EventKind = C.HPT_EVENT_UNPROVEN
	// EventCheckpoint is checked with the next [Reader.Settle].
	EventCheckpoint EventKind = C.HPT_EVENT_CHECKPOINT
	// EventEnd means that nothing follows.
	EventEnd EventKind = C.HPT_EVENT_END
)

// An Event is what a frame brought. The message lies inside the frame.
type Event struct {
	Kind     EventKind
	Position uint64
	Message  []byte
}

// Take reads a frame. An encrypted message is decrypted in place, and the frame may be overwritten even if it is
// refused. The reader itself does not change then.
func (r *Reader) Take(frame []byte) (Event, error) {
	defer runtime.KeepAlive(r)
	if len(frame) == 0 {
		return Event{}, Malformed
	}
	var e C.hpt_event
	code := C.hpt_reader_take(r.h, (*C.uint8_t)(unsafe.SliceData(frame)), C.size_t(len(frame)), &e)
	if err := refused(code); err != nil {
		return Event{}, err
	}
	message := frame[e.offset : e.offset+e.length : e.offset+e.length]
	return Event{EventKind(e.kind), uint64(e.position), message}, nil
}

// Settle checks the checkpoints that arrived. In a stream in order, one signature covers all of them. If one of them is
// not genuine, this returns an error, but the others count all the same.
func (r *Reader) Settle() error {
	defer runtime.KeepAlive(r)
	return refused(C.hpt_reader_settle(r.h))
}

// Proven is for a stream in order: all messages below this position are proven by a signature.
func (r *Reader) Proven() uint64 {
	defer runtime.KeepAlive(r)
	return uint64(C.hpt_reader_proven(r.h))
}

// Ended is true if the sender said that nothing follows. If it said so with a checkpoint, Settle has checked it.
func (r *Reader) Ended() bool {
	defer runtime.KeepAlive(r)
	return C.hpt_reader_ended(r.h) == 1
}

// Evidence is something that proves one message to others. The checkpoint that covers it has to be among those that are
// kept. The frame is needed only for streams for everybody in any order.
func (r *Reader) Evidence(position uint64, frame []byte) ([]byte, error) {
	defer runtime.KeepAlive(r)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_reader_evidence(r.h, C.uint64_t(position), view(frame), out)
	})
}
