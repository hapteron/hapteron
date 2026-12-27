// Package hapteron proves who said something, with few post-quantum signatures: one signature can cover many statements,
// and in a stream the messages between two signatures are proven by tags or hashes.
//
//	place, _ := hapteron.NewPlace("example", hapteron.SHA256, "")
//	key, _ := hapteron.GenerateKey(hapteron.MLDSA65)
//	proof, _ := key.Prove(place, hapteron.KindMessage, []byte("hello"))
//	err := place.Verify(key.Authority(), hapteron.KindMessage, []byte("hello"), proof)
//
// This calls the C interface through cgo. bindings/build.sh puts the library where this package looks for it.
//
// A Place and a Key can be used by many goroutines at once. A Source and a Reader belong to one at a time. What the library
// keeps is released when Go has no use for it any more. Close does it earlier: nobody may be using the object then.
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
	"runtime"
	"runtime/cgo"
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

// Refused is the error for every answer that is no. The numbers never change.
type Refused int32

const (
	Malformed        Refused = C.HPT_R_MALFORMED
	TooLong          Refused = C.HPT_R_TOO_LONG
	TooDeep          Refused = C.HPT_R_TOO_DEEP
	UnknownModule    Refused = C.HPT_R_UNKNOWN_MODULE
	WrongForm        Refused = C.HPT_R_WRONG_FORM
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
	BadTag           Refused = C.HPT_R_BAD_TAG
	OutOfOrder       Refused = C.HPT_R_OUT_OF_ORDER
	Repeated         Refused = C.HPT_R_REPEATED
	Ended            Refused = C.HPT_R_ENDED
	OtherHistory     Refused = C.HPT_R_OTHER_HISTORY
	NoCheckpoint     Refused = C.HPT_R_NO_CHECKPOINT
	CheckpointDue    Refused = C.HPT_R_CHECKPOINT_DUE
	NothingNew       Refused = C.HPT_R_NOTHING_NEW
	NotSigned        Refused = C.HPT_R_NOT_SIGNED
	NoSpace          Refused = C.HPT_R_NO_SPACE
	Busy             Refused = C.HPT_R_BUSY
	Gone             Refused = C.HPT_R_GONE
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

func view(b []byte) C.hpt_view {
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

func take(b C.hpt_bytes) []byte {
	defer C.hpt_release(b)
	return C.GoBytes(unsafe.Pointer(b.data), C.int(b.length))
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

func seconds(t time.Time) C.uint64_t {
	if t.IsZero() {
		return 0
	}
	return C.uint64_t(t.Unix())
}

// ---- Where statements count ----

// A Place is where statements count: a name, the algorithms, the time, and what was revoked. What is signed for one domain
// does not count in another.
type Place struct {
	h       *C.hpt_place
	cleanup runtime.Cleanup
}

// NewPlace makes a place. The hash is usually SHA256. The store is a file that remembers grants and revocations. Without a
// name, they are remembered in memory only.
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
func (p *Place) Close() {
	p.cleanup.Stop()
	C.hpt_place_free(p.h)
	p.h = nil
}

// SetTime makes the place use this time instead of the clock. The zero time goes back to the clock.
func (p *Place) SetTime(now time.Time) {
	C.hpt_place_set_time(p.h, seconds(now))
	runtime.KeepAlive(p)
}

// Without takes an algorithm out of use. Call this before the place is used for anything else.
func (p *Place) Without(algorithm Algorithm) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_place_without(p.h, C.int32_t(algorithm)))
}

// WithSignature adds a signature algorithm that the library does not have. The function says whether a signature of this
// digest is right, and a panic counts as a no. Many goroutines may call it at once. The number is up to you: those below
// -65536 are for private use. Call this before the place is used for anything else.
func (p *Place) WithSignature(algorithm Algorithm, check func(public, digest, signature []byte) bool) error {
	defer runtime.KeepAlive(p)
	return refused(C.with_signature(p.h, C.int32_t(algorithm), C.uintptr_t(cgo.NewHandle(check))))
}

// ID is the hash of an authority, which is always short.
func (p *Place) ID(authority []byte) ([]byte, error) {
	defer runtime.KeepAlive(p)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_id(p.h, view(authority), out) })
}

// Digest is what the signature of a key covers.
func (p *Place) Digest(kind Kind, content []byte) ([]byte, error) {
	defer runtime.KeepAlive(p)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_digest(p.h, C.uint8_t(kind), view(content), out) })
}

// Verify returns nil only if this authority authorised this content.
func (p *Place) Verify(authority []byte, kind Kind, content, proof []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_verify(p.h, view(authority), C.uint8_t(kind), view(content), view(proof)))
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

// Record remembers a grant, so that proofs need not show it any more.
func (p *Place) Record(g Grant) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_record(p.h, view(g.Grantor), view(g.Grantee), seconds(g.Since), seconds(g.Until), view(g.Evidence)))
}

// Revoke ends a grant or a stream for good. The evidence comes from [Revocation].
func (p *Place) Revoke(author []byte, kind Kind, content, evidence []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_revoke(p.h, view(author), C.uint8_t(kind), view(content), view(evidence)))
}

// RevokeAll ends everything that this author signed so far. The evidence comes from [RevocationOfAll].
func (p *Place) RevokeAll(author, evidence []byte) error {
	defer runtime.KeepAlive(p)
	return refused(C.hpt_revoke_all(p.h, view(author), view(evidence)))
}

// ---- Signers ----

// A Signer speaks for an authority: a [Key], several signers in a [Group], or a type of your own whose key is somewhere else.
// See [AuthorityOf] and [ProofOf] for that.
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

func newKey(h *C.hpt_key) (*Key, error) {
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
	var h *C.hpt_key
	if err := refused(C.hpt_key_new(C.int32_t(algorithm), view(private), &h)); err != nil {
		return nil, err
	}
	return newKey(h)
}

// GenerateKey makes a key that is gone when the program ends.
func GenerateKey(algorithm Algorithm) (*Key, error) {
	private, err := NewPrivateKey(algorithm)
	if err != nil {
		return nil, err
	}
	return NewKey(algorithm, private)
}

// RemoteKey is a key that a hapterond keeps in another process.
func RemoteKey(socket, name string) (*Key, error) {
	s, n := C.CString(socket), C.CString(name)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(n))
	var h *C.hpt_key
	if err := refused(C.hpt_key_remote(s, n, &h)); err != nil {
		return nil, err
	}
	return newKey(h)
}

// Shared is for many goroutines: what they want to have signed at the same time shares a signature. At most this many
// statements wait. This takes the key over.
func (k *Key) Shared(place *Place, most int) (*Key, error) {
	defer runtime.KeepAlive(place)
	k.cleanup.Stop()
	inner := k.h
	k.h = nil
	var h *C.hpt_key
	if err := refused(C.hpt_key_shared(place.h, inner, C.size_t(most), &h)); err != nil {
		return nil, err
	}
	return newKey(h)
}

// Close releases the key.
func (k *Key) Close() {
	k.cleanup.Stop()
	C.hpt_key_free(k.h)
	k.h = nil
}

// Authority says who this key speaks for.
func (k *Key) Authority() []byte { return k.authority }

// Prove makes the proof that this authority authorises this content.
func (k *Key) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	defer runtime.KeepAlive(k)
	defer runtime.KeepAlive(place)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_key_prove(place.h, k.h, C.uint8_t(kind), view(content), out)
	})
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
	var pin runtime.Pinner
	defer pin.Unpin()
	v, n := views(members, &pin)
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_threshold(C.uint8_t(need), v, n, out) })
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

// Grant says that the grantor gave its word to the grantee, from one second to another, both included.
type Grant struct {
	Grantor, Grantee  []byte
	Since, Until      time.Time
	Evidence, Content []byte
}

// NewGrant lets the grantor give its word to an authority.
func NewGrant(place *Place, grantor Signer, grantee []byte, since, until time.Time) (Grant, error) {
	defer runtime.KeepAlive(place)
	g := Grant{Grantor: grantor.Authority(), Grantee: grantee, Since: since, Until: until}
	var err error
	g.Content, err = result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_grant(place.h, view(g.Grantor), view(grantee), seconds(since), seconds(until), out)
	})
	if err != nil {
		return g, err
	}
	g.Evidence, err = grantor.Prove(place, KindGrant, g.Content)
	return g, err
}

type granted struct {
	grant    Grant
	signer   Signer
	evidence []byte
}

// Granted is a signer that got a grant. It speaks for the grantor.
func Granted(grant Grant, signer Signer) Signer { return &granted{grant, signer, grant.Evidence} }

// GrantedAndRecorded is the same with short proofs. They convince only places that have recorded the grant.
func GrantedAndRecorded(grant Grant, signer Signer) Signer { return &granted{grant, signer, nil} }

func (g *granted) Authority() []byte { return g.grant.Grantor }

func (g *granted) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	defer runtime.KeepAlive(place)
	proof, err := g.signer.Prove(place, kind, content)
	if err != nil {
		return nil, err
	}
	since, until := seconds(g.grant.Since), seconds(g.grant.Until)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_granted_proof(place.h, view(g.grant.Grantee), since, until, view(g.evidence), view(proof), out)
	})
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

// Revocation is the evidence for [Place.Revoke]. The kind and the content are those of the statement that began it: KindGrant
// and [Grant.Content], or KindOpen and [Source.Content].
func Revocation(place *Place, author Signer, kind Kind, content []byte) ([]byte, error) {
	digest, err := place.Digest(kind, content)
	if err != nil {
		return nil, err
	}
	return author.Prove(place, KindRevoke, digest)
}

// RevocationOfAll is the evidence for [Place.RevokeAll].
func RevocationOfAll(place *Place, author Signer) ([]byte, error) {
	defer runtime.KeepAlive(place)
	content, err := result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_revoke_all_content(place.h, view(author.Authority()), out)
	})
	if err != nil {
		return nil, err
	}
	return author.Prove(place, KindRevokeAll, content)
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

// NewInvitation asks for a stream until some time. The best offer comes first. Without offers, there is no key. me may be nil,
// but nobody encrypts for a reader that does not say who it is.
func NewInvitation(place *Place, me Signer, until time.Time, offers ...Offer) (*Invitation, error) {
	defer runtime.KeepAlive(place)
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
	// The stream counts from Since to Until, both included.
	Since, Until time.Time
	// Introduce sends the authority of the author along, for readers that know only its hash.
	Introduce bool
	// Answer is for the reader that asked for the stream.
	Answer *Answer
}

// A Source is the sending side of a stream.
type Source struct {
	// Frame is the first one to send.
	Frame []byte
	// Content is what [Revocation] needs to end the stream, together with KindOpen.
	Content []byte
	place   *Place
	h       *C.hpt_source
	cleanup runtime.Cleanup
}

// Open opens a stream.
func Open(place *Place, author Signer, t Terms) (*Source, error) {
	defer runtime.KeepAlive(place)
	var pin runtime.Pinner
	defer pin.Unpin()
	terms := C.hpt_terms{
		window: C.uint32_t(t.Window), audience: pinned(t.Audience, &pin), label: pinned(t.Label, &pin),
		signer: pinned(t.CheckpointSigner, &pin), since: seconds(t.Since), until: seconds(t.Until),
	}
	if t.AnyOrder {
		terms.order = C.HPT_ANY
	}
	if t.Introduce {
		terms.introduce = 1
	}
	var answer *C.hpt_answer
	if t.Answer != nil {
		t.Answer.cleanup.Stop()
		answer, t.Answer.h = t.Answer.h, nil
	}
	s := &Source{place: place}
	var draft *C.hpt_draft
	var err error
	s.Content, err = result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_draft_new(place.h, view(author.Authority()), &terms, answer, &draft, out)
	})
	if err != nil {
		return nil, err
	}
	proof, err := author.Prove(place, KindOpen, s.Content)
	if err != nil {
		C.hpt_draft_free(draft)
		return nil, err
	}
	s.Frame, err = result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_new(draft, view(proof), &s.h, out) })
	if err != nil {
		return nil, err
	}
	s.cleanup = runtime.AddCleanup(s, func(h *C.hpt_source) { C.hpt_source_free(h) }, s.h)
	return s, nil
}

// Close releases the source. It says nothing to the reader: see [Source.End] and [Source.Checkpoint].
func (s *Source) Close() {
	s.cleanup.Stop()
	C.hpt_source_free(s.h)
	s.h = nil
}

// Stream is what the stream is known by.
func (s *Source) Stream() ([]byte, error) { return s.place.Digest(KindOpen, s.Content) }

// Room is how many messages fit before a checkpoint has to be sent.
func (s *Source) Room() uint64 {
	defer runtime.KeepAlive(s)
	return uint64(C.hpt_source_room(s.h))
}

// Data appends the frame for a message to a buffer, which may be nil. It is not for streams for everybody in any order.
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

// Checkpoint makes one signature for everything since the last time. The first frame is the checkpoint, the others are the
// messages that were added. last: nothing follows. If this fails, it can be tried again.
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

// Cut is the first half of [Source.Checkpoint]: the content of the statement KindCheckpoint that has to be signed. The stream
// can go on in the meantime.
func (s *Source) Cut(last bool) ([]byte, error) {
	defer runtime.KeepAlive(s)
	var l C.uint8_t
	if last {
		l = 1
	}
	return result(func(out *C.hpt_bytes) C.int32_t { return C.hpt_source_cut(s.h, l, out) })
}

// Confirm is the second half of [Source.Checkpoint]: the frames to send.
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
	Author, Stream, Label []byte
	h                     *C.hpt_reader
	cleanup               runtime.Cleanup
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
		expect.invitation = e.Invitation.h
	}
	r := &Reader{}
	if err := refused(C.hpt_reader_new(place.h, &expect, view(frame), &r.h)); err != nil {
		return nil, err
	}
	r.cleanup = runtime.AddCleanup(r, func(h *C.hpt_reader) { C.hpt_reader_free(h) }, r.h)
	var author, stream, label C.hpt_bytes
	if err := refused(C.hpt_reader_about(r.h, &author, &stream, &label)); err != nil {
		return nil, err
	}
	r.Author, r.Stream, r.Label = take(author), take(stream), take(label)
	return r, nil
}

// Close releases the reader.
func (r *Reader) Close() {
	r.cleanup.Stop()
	C.hpt_reader_free(r.h)
	r.h = nil
}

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

// Take reads a frame. It is overwritten: an encrypted message is decrypted in place.
func (r *Reader) Take(frame []byte) (Event, error) {
	defer runtime.KeepAlive(r)
	if len(frame) == 0 {
		return Event{}, Malformed
	}
	var e C.hpt_event
	if err := refused(C.hpt_reader_take(r.h, (*C.uint8_t)(unsafe.SliceData(frame)), C.size_t(len(frame)), &e)); err != nil {
		return Event{}, err
	}
	message := frame[e.offset : e.offset+e.length : e.offset+e.length]
	return Event{EventKind(e.kind), uint64(e.position), message}, nil
}

// Settle checks the checkpoints that arrived. In a stream in order, one signature covers all of them.
func (r *Reader) Settle() error {
	defer runtime.KeepAlive(r)
	return refused(C.hpt_reader_settle(r.h))
}

// Proven is for a stream in order: all messages below this position are proven by a signature.
func (r *Reader) Proven() uint64 {
	defer runtime.KeepAlive(r)
	return uint64(C.hpt_reader_proven(r.h))
}

// Evidence is something that proves one message to others. The frame is needed only for streams for everybody in any order.
func (r *Reader) Evidence(position uint64, frame []byte) ([]byte, error) {
	defer runtime.KeepAlive(r)
	return result(func(out *C.hpt_bytes) C.int32_t {
		return C.hpt_reader_evidence(r.h, C.uint64_t(position), view(frame), out)
	})
}
