package hapteron

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// failed is for a function that also has another result.
func failed[T any](_ T, err error) error { return err }

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refuses(t *testing.T, err error, why Refused) {
	t.Helper()
	if err != error(why) {
		t.Fatalf("%v, but it should be: %v", err, why)
	}
}

func equal[T any](t *testing.T, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%v, but it should be: %v", got, want)
	}
}

func at(seconds int64) time.Time { return time.Unix(seconds, 0) }

func newPlace(t *testing.T) *Place {
	place := must(NewPlace("test", SHA256, ""))
	ok(t, place.SetTime(at(100)))
	return place
}

func shuffle(all [][]byte) {
	rand.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })
}

// elsewhere is a signer whose key the library never sees: with Go 1.27, it is in Go's own ML-DSA.
type elsewhere struct {
	public []byte
	sign   func(place *Place, kind Kind, content []byte) ([]byte, error)
	signed []Kind
	broken bool
}

func (e *elsewhere) Authority() []byte { return must(AuthorityOf(MLDSA65, e.public)) }

func (e *elsewhere) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	if e.broken {
		return nil, errors.New("the security module does not answer")
	}
	e.signed = append(e.signed, kind)
	signature, err := e.sign(place, kind, content)
	if err != nil {
		return nil, err
	}
	return ProofOf(signature)
}

func TestKeys(t *testing.T) {
	place, x := newPlace(t), []byte("x")
	for _, algorithm := range []Algorithm{MLDSA44, MLDSA65, MLDSA87, Ed25519, P256} {
		refuses(t, failed(NewKey(algorithm, x)), BadKey)
		private := must(NewPrivateKey(algorithm))
		key := must(NewKey(algorithm, private))
		equal(t, key.Authority(), must(NewKey(algorithm, private)).Authority())
		proof := must(key.Prove(place, KindMessage, x))
		ok(t, place.Verify(key.Authority(), KindMessage, x, proof))
		refuses(t, place.Verify(key.Authority(), KindMessage, []byte("y"), proof), BadSignature)
		refuses(t, place.Verify(key.Authority(), KindOpen, x, proof), BadSignature)
		refuses(t, must(NewPlace("elsewhere", SHA256, "")).Verify(key.Authority(), KindMessage, x, proof), BadSignature)
		careful := must(NewPlace("test", SHA256, ""))
		ok(t, careful.Without(algorithm))
		refuses(t, careful.Verify(key.Authority(), KindMessage, x, proof), UnknownModule)
	}
	refuses(t, failed(NewKey(1, x)), UnknownModule)
	refuses(t, failed(OpenKey("/nowhere/at/all")), File)
	equal(t, BadKey.Error(), "not a key for this algorithm")
}

// p384 is an algorithm that the library does not have. -51 is its number in the list of IANA.
type p384 struct{ *ecdsa.PrivateKey }

func (k p384) Authority() []byte {
	public := must(k.PublicKey.ECDH()).Bytes()
	return must(AuthorityOf(-51, public))
}

func (k p384) Prove(place *Place, kind Kind, content []byte) ([]byte, error) {
	hash := sha512.Sum384(must(place.Digest(kind, content)))
	return ProofOf(must(ecdsa.SignASN1(crand.Reader, k.PrivateKey, hash[:])))
}

func checkP384(public, digest, signature []byte) bool {
	x, y := elliptic.Unmarshal(elliptic.P384(), public)
	hash := sha512.Sum384(digest)
	return ecdsa.VerifyASN1(&ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}, hash[:], signature)
}

func TestAnAlgorithmFromOutside(t *testing.T) {
	place, plain, x := newPlace(t), newPlace(t), []byte("x")
	ok(t, place.WithSignature(-51, checkP384))
	refuses(t, place.WithSignature(0, checkP384), Argument)
	both := must(Group(2, p384{must(ecdsa.GenerateKey(elliptic.P384(), crand.Reader))}, must(GenerateKey(MLDSA65))))
	proof := must(both.Prove(place, KindMessage, x))
	ok(t, place.Verify(both.Authority(), KindMessage, x, proof))
	refuses(t, place.Verify(both.Authority(), KindMessage, []byte("y"), proof), BadSignature)
	refuses(t, plain.Verify(both.Authority(), KindMessage, x, proof), UnknownModule)
	ok(t, plain.WithSignature(-51, func(_, _, _ []byte) bool { panic("out of order") }))
	refuses(t, plain.Verify(both.Authority(), KindMessage, x, proof), BadSignature)
	plain.Close()
}

func TestOneSignatureForMany(t *testing.T) {
	place, outside := newPlace(t), newElsewhere()
	contents := make([][]byte, 1000)
	for i := range contents {
		contents[i] = fmt.Append(nil, i)
	}
	shared := must(must(GenerateKey(MLDSA65)).Shared(place, 100_000))
	for _, signer := range []Signer{outside, must(GenerateKey(MLDSA65)), shared} {
		for i, proof := range must(ProveAll(place, signer, KindMessage, contents)) {
			ok(t, place.Verify(signer.Authority(), KindMessage, contents[i], proof))
			if len(proof) > 3310+330 {
				t.Fatal(len(proof))
			}
		}
	}
	equal(t, len(must(ProveAll(place, outside, KindMessage, nil))), 0)
	equal(t, outside.signed, []Kind{KindList})
	refuses(t, failed(shared.Prove(must(NewPlace("elsewhere", SHA256, "")), KindMessage, contents[0])), OtherPlace)
	var group sync.WaitGroup
	for i := range 200 {
		group.Add(1)
		go func() {
			defer group.Done()
			content := fmt.Append(nil, "from goroutine ", i)
			proof := must(shared.Prove(place, KindMessage, content))
			if err := place.Verify(shared.Authority(), KindMessage, content, proof); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
}

func TestGroups(t *testing.T) {
	place, x := newPlace(t), []byte("x")
	main, other := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	both, one := must(Group(2, main, other)), must(Group(1, Absent(main.Authority()), other))
	equal(t, both.Authority(), must(Threshold(2, main.Authority(), other.Authority())))
	equal(t, len(must(place.ID(both.Authority()))), 32)
	ok(t, place.Verify(both.Authority(), KindMessage, x, must(both.Prove(place, KindMessage, x))))
	ok(t, place.Verify(one.Authority(), KindMessage, x, must(one.Prove(place, KindMessage, x))))
	refuses(t, place.Verify(both.Authority(), KindMessage, x, must(one.Prove(place, KindMessage, x))), TooFew)
}

func TestGrants(t *testing.T) {
	place, x := newPlace(t), []byte("x")
	main, other := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	worker := must(Limited(place, KindMessage, other))
	grant := must(NewGrant(place, main, worker.Authority(), at(50), at(150)))
	equal(t, must(ReadGrant(grant)), Grant{main.Authority(), worker.Authority(), at(50), at(150), 0})
	equal(t, must(ReadHeader(grant)), Header{Length: uint32(len(grant)), Type: FrameGrant})
	shown, short := must(Granted(grant, worker)), must(GrantedAndRecorded(grant, worker))
	verify := func(s Signer, kind Kind) error {
		return place.Verify(main.Authority(), kind, x, must(s.Prove(place, kind, x)))
	}
	ok(t, verify(shown, KindMessage))
	refuses(t, verify(shown, KindOpen), NotAllowed)
	refuses(t, failed(Granted(grant, other)), OtherKey)
	refuses(t, failed(Granted(grant[1:], worker)), Malformed)
	refuses(t, verify(short, KindMessage), NotRecorded)
	ok(t, place.Record(grant))
	ok(t, verify(short, KindMessage))
	// a proof that was made without knowing about the grant
	finished := must(worker.Prove(place, KindMessage, x))
	ok(t, place.Verify(main.Authority(), KindMessage, x, must(GrantedProof(place, grant, finished, false))))
	proof := must(GrantedProof(place, grant, finished, true))
	if len(proof) > 200 {
		t.Fatal(len(proof))
	}

	for now, why := range map[int64]error{49: NotNow, 50: nil, 150: nil, 151: NotNow} {
		ok(t, place.SetTime(at(now)))
		equal(t, place.CheckGrant(grant), why)
		equal(t, place.Verify(main.Authority(), KindMessage, x, proof), why)
	}
	ok(t, place.SetTime(at(100)))
	refuses(t, failed(Revocation(place, other, grant)), OtherAuthor)
	revocation := must(Revocation(place, main, grant))
	equal(t, must(ReadHeader(revocation)).Type, FrameRevocation)
	equal(t, must(RevocationAuthor(revocation)), main.Authority())
	refuses(t, failed(RevocationAuthor(grant)), Malformed)
	forged := bytes.Clone(revocation)
	forged[len(forged)-1] ^= 1
	refuses(t, place.Revoke(forged), BadSignature)
	for range 2 {
		ok(t, place.Revoke(revocation))
	}
	refuses(t, place.CheckGrant(grant), Revoked)
	refuses(t, place.Record(grant), Revoked)
	refuses(t, verify(shown, KindMessage), Revoked)
	refuses(t, verify(short, KindMessage), Revoked)
}

func TestTheEndOfEverything(t *testing.T) {
	main, other, x := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519)), []byte("x")
	file, uninformed := filepath.Join(t.TempDir(), "store"), newPlace(t)
	var before Signer
	for range 3 {
		place, second := must(NewPlace("test", SHA256, file)), must(NewPlace("test", SHA256, file))
		ok(t, place.SetTime(at(100)))
		ok(t, second.SetTime(at(100)))
		verify := func(p *Place, s Signer) error {
			return p.Verify(main.Authority(), KindMessage, x, must(s.Prove(place, KindMessage, x)))
		}
		if before == nil {
			before = must(Granted(must(NewGrant(place, main, other.Authority(), time.Time{}, at(200))), other))
			ok(t, verify(place, before))
			ok(t, place.Revoke(must(RevocationOfAll(place, main))))
		}
		refuses(t, verify(place, before), OldEpoch)
		grant := must(NewGrant(place, main, other.Authority(), time.Time{}, at(200)))
		equal(t, must(ReadGrant(grant)), Grant{main.Authority(), other.Authority(), at(0), at(200), 1})
		after := must(Granted(grant, other))
		time.Sleep(150 * time.Millisecond) // a place looks into the file ten times a second
		ok(t, verify(second, after))
		refuses(t, verify(uninformed, after), NewEpoch)
		ok(t, verify(place, main)) // a single message goes on to count
		place.Close()
		second.Close()
	}
	refuses(t, failed(NewPlace("test", SHA256, "/nowhere/at/all")), File)
}

func TestWhoSigned(t *testing.T) {
	place, x := newPlace(t), []byte("x")
	main, other, third := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519)), must(GenerateKey(P256))
	group := must(Group(2, other, Absent(main.Authority()), third))
	signer := must(Granted(must(NewGrant(place, main, group.Authority(), time.Time{}, at(150))), group))
	digest := must(place.Digest(KindMessage, x))
	ask := func(s Signer) Signers {
		return must(place.VerifyDigest(s.Authority(), digest, must(s.Prove(place, KindMessage, x))))
	}
	equal(t, ask(main), Signers{Keys: [][]byte{main.Authority()}})
	equal(t, ask(signer), Signers{[][]byte{other.Authority(), third.Authority()}, at(150)})
	wrong := must(main.Prove(place, KindMessage, []byte("y")))
	refuses(t, failed(place.VerifyDigest(main.Authority(), digest, wrong)), BadSignature)
}

func TestAContentInPieces(t *testing.T) {
	place, key, content := newPlace(t), must(GenerateKey(MLDSA65)), make([]byte, 100_000)
	must(crand.Read(content))
	digester := must(NewDigester(place, KindMessage))
	for piece := range slices.Chunk(content, 999) {
		equal(t, must(io.Writer(digester).Write(piece)), len(piece))
	}
	digest := must(digester.Finish())
	equal(t, digest, must(place.Digest(KindMessage, content)))
	ok(t, place.Verify(key.Authority(), KindMessage, content, must(key.ProveDigest(digest))))
	refuses(t, failed(digester.Write(content)), Argument)
	refuses(t, failed(digester.Finish()), Argument)
	shared := must(key.Shared(place, 100))
	refuses(t, failed(shared.ProveDigest(digest)), Argument)
}

func TestWhatDoesNotFit(t *testing.T) {
	place, key, x := newPlace(t), must(GenerateKey(MLDSA65)), []byte("x")
	name, early := key.Authority(), at(-1)
	for i, err := range []error{
		place.SetTime(early),
		failed(NewGrant(place, key, x, early, at(200))),
		failed(NewGrant(place, key, x, at(0), early)),
		failed(Open(place, key, Terms{Window: 10, Until: early})),
		failed(Open(place, key, Terms{Window: 10, Since: early, Until: at(200)})),
		failed(NewInvitation(place, key, early)),
		failed(Threshold(-1, name)),
		failed(Threshold(math.MinInt+1, name)), // the last bits are those of 1
		failed(Group(math.MinInt+1, key)),
		failed(key.Shared(place, -1)),
	} {
		if err != Argument {
			t.Errorf("%d: %v", i, err)
		}
	}
	refuses(t, failed(Threshold(257, name)), WrongForm)
	refuses(t, failed(NewGrant(place, key, x, at(0), at(99))), NotNow)
	refuses(t, failed(Open(place, key, Terms{Window: 10, Until: at(99)})), NotNow)
	refuses(t, failed(NewInvitation(place, key, at(99))), NotNow)
	equal(t, place.Time(), at(100))
	ok(t, place.Verify(name, KindMessage, x, must(key.Prove(place, KindMessage, x))))
}

func TestTimes(t *testing.T) {
	place, key := newPlace(t), must(GenerateKey(Ed25519))
	equal(t, place.Time(), at(100))
	ok(t, place.SetTime(time.Time{}))
	if behind := time.Since(place.Time()); behind < 0 || behind > time.Minute {
		t.Fatal(behind)
	}
	grant := must(ReadGrant(must(NewGrant(place, key, nil, time.Time{}, at(math.MaxInt64)))))
	if !grant.Until.After(time.Now()) {
		t.Fatal(grant.Until)
	}
}

// open opens a stream that answers an invitation, and reads it. Without a seal, there is no key.
func open(t *testing.T, place *Place, author Signer, seal Algorithm, terms Terms) (*Source, *Reader) {
	t.Helper()
	me := must(GenerateKey(Ed25519))
	invitation := must(NewInvitationWithoutKey(place, me, at(200)))
	if seal != 0 {
		invitation = must(NewInvitation(place, me, at(200), Offer{seal, XWing}, Offer{AES256GCM, MLKEM768}))
	}
	terms.Label, terms.Until, terms.Introduce = []byte("test"), at(200), true
	terms.Answer = must(Accept(place, invitation.Frame))
	equal(t, terms.Answer.Reader, me.Authority())
	source := must(Open(place, author, terms))
	expect := Expect{AuthorID: must(place.ID(author.Authority())), Me: me.Authority(), Invitation: invitation}
	expect.Window, expect.Keep = terms.Window, 10
	reader := must(Read(place, expect, source.Frame))
	equal(t, reader.Author, author.Authority())
	equal(t, reader.Stream, source.Stream)
	equal(t, string(reader.Label), "test")
	equal(t, reader.Signers, [][]byte{author.Authority()})
	equal(t, []time.Time{source.Until, reader.Until}, []time.Time{at(200), at(200)})
	encrypted := seal == AES256GCM || seal == ChaCha20Poly1305
	equal(t, []bool{source.Encrypted, reader.Encrypted}, []bool{encrypted, encrypted})
	return source, reader
}

func TestInOrder(t *testing.T) {
	for _, seal := range []Algorithm{0, HMACSHA256, AES256GCM} {
		place, author := newPlace(t), newElsewhere()
		source, reader := open(t, place, author, seal, Terms{Window: 50})
		kind := EventMessage
		if seal == 0 {
			kind = EventUnproven
		}
		var buffer []byte
		for i := range uint64(120) {
			if source.Room() == 0 {
				author.broken = true
				if failed(source.Checkpoint(author, false)) == nil {
					t.Fatal("nobody signed this")
				}
				author.broken = false
				frames := must(source.Checkpoint(author, false))
				equal(t, len(frames), 1)
				equal(t, must(reader.Take(frames[0])).Kind, EventCheckpoint)
				ok(t, reader.Settle())
				equal(t, reader.Proven(), i)
			}
			message := fmt.Append(nil, "message ", i)
			buffer = must(source.Data(buffer[:0], message))
			equal(t, bytes.Contains(buffer, message), seal != AES256GCM)
			again, damaged := bytes.Clone(buffer), bytes.Clone(buffer)
			damaged[len(damaged)-1] ^= 1
			if seal != 0 {
				refuses(t, failed(reader.Take(damaged)), BadTag)
			}
			equal(t, must(reader.Take(buffer)), Event{kind, i, message})
			refuses(t, failed(reader.Take(again)), Repeated)
		}
		end := must(source.Checkpoint(author, true))[0]
		equal(t, must(ReadHeader(end)), Header{uint32(len(end)), FrameCheckpoint, true, [8]byte(reader.Stream), 100})
		must(reader.Take(end))
		equal(t, reader.Ended(), false)
		ok(t, reader.Settle())
		equal(t, reader.Proven(), 120)
		equal(t, reader.Ended(), true)

		evidence := must(reader.Evidence(77, nil))
		check := func(message string) (Shown, error) {
			return place.CheckEvidence(author.Authority(), []byte(message), evidence)
		}
		equal(t, must(check("message 77")), Shown{77, source.Stream, []byte("test")})
		refuses(t, failed(check("message 78")), BadSignature)
		ok(t, place.Revoke(must(Revocation(place, author, source.Frame))))
		refuses(t, failed(check("message 77")), Revoked)
	}
}

func TestAnyOrder(t *testing.T) {
	for _, seal := range []Algorithm{AES256GMAC, ChaCha20Poly1305} {
		place, author := newPlace(t), must(GenerateKey(MLDSA65))
		source, reader := open(t, place, author, seal, Terms{AnyOrder: true})
		frames := make([][]byte, 40, 41)
		for i := range frames {
			frames[i] = must(source.Data(nil, fmt.Append(nil, i)))
		}
		first := bytes.Clone(frames[0])
		frames = append(frames, must(source.End()))
		shuffle(frames)
		got := map[EventKind]int{}
		for _, f := range frames {
			e := must(reader.Take(f))
			got[e.Kind]++
			if e.Kind == EventMessage {
				equal(t, string(e.Message), fmt.Sprint(e.Position))
			}
		}
		equal(t, got, map[EventKind]int{EventMessage: 40, EventEnd: 1})
		equal(t, reader.Ended(), true)
		refuses(t, failed(reader.Take(first)), Repeated)
		refuses(t, failed(reader.Take(nil)), Malformed)
		refuses(t, failed(source.Checkpoint(author, false)), NotThisKind)
	}
}

func TestAnyOrderForEverybody(t *testing.T) {
	place, author := newPlace(t), must(GenerateKey(MLDSA65))
	source, reader := open(t, place, author, 0, Terms{AnyOrder: true, Window: 50})
	for i := range 40 {
		ok(t, source.Add(fmt.Append(nil, i)))
	}
	all := must(source.Checkpoint(author, false))
	checkpoint, again, frames := all[0], bytes.Clone(all[0]), all[1:]
	equal(t, len(frames), 40)
	refuses(t, failed(reader.Take(bytes.Clone(frames[0]))), NoCheckpoint)
	must(reader.Take(checkpoint))
	ok(t, reader.Settle())
	shuffle(frames)
	for _, f := range frames[:20] {
		whole := bytes.Clone(f)
		e := must(reader.Take(f))
		equal(t, e.Kind, EventMessage)
		equal(t, string(e.Message), fmt.Sprint(e.Position))
		evidence := must(reader.Evidence(e.Position, whole))
		equal(t, must(place.CheckEvidence(author.Authority(), e.Message, evidence)).Position, e.Position)
	}
	refuses(t, failed(reader.Take(again)), Repeated)
	refuses(t, failed(source.Data(nil, nil)), NotThisKind)
}

func TestACheckpointOfSomebodyElse(t *testing.T) {
	place, author, other := newPlace(t), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	for _, seal := range []Algorithm{0, AES256GCM} {
		source, reader := open(t, place, author, seal, Terms{Window: 10})
		must(reader.Take(must(source.Data(nil, []byte("a")))))
		refuses(t, failed(source.Checkpoint(other, false)), BadSignature)
		must(source.Cut(false))
		refuses(t, failed(source.Confirm(must(author.Prove(place, KindMessage, []byte("x"))))), BadSignature)
		ok(t, source.PutBack())
		for _, f := range must(source.Checkpoint(author, false)) {
			must(reader.Take(f))
		}
		ok(t, reader.Settle())
		equal(t, reader.Proven(), 1)
	}
}

func TestAStreamWithAGrant(t *testing.T) {
	place, main, other := newPlace(t), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	author := must(Granted(must(NewGrant(place, main, other.Authority(), time.Time{}, at(150))), other))
	source := must(Open(place, author, Terms{Window: 10, Until: at(1000)}))
	reader := must(Read(place, Expect{Author: main.Authority(), Window: 10}, source.Frame))
	equal(t, []time.Time{source.Until, reader.Until}, []time.Time{at(150), at(150)})
	equal(t, reader.Signers, [][]byte{other.Authority()})
	must(reader.Take(must(source.Data(nil, []byte("a")))))
	ok(t, place.SetTime(at(151)))
	refuses(t, failed(reader.Take(must(source.Data(nil, []byte("b"))))), NotNow)
}

func TestFramesOneAfterAnother(t *testing.T) {
	place, author := newPlace(t), must(GenerateKey(MLDSA65))
	source, reader := open(t, place, author, 0, Terms{Window: 10})
	var arrived []byte
	for i := range 3 {
		arrived = must(source.Data(arrived, fmt.Append(nil, i)))
	}
	checkpoint := must(source.Checkpoint(author, false))[0]
	arrived = append(arrived, checkpoint...)
	for _, kind := range []EventKind{EventUnproven, EventUnproven, EventUnproven, EventCheckpoint} {
		length := must(ReadHeader(arrived)).Length
		equal(t, must(reader.Take(arrived[:length])).Kind, kind)
		arrived = arrived[length:]
	}
	equal(t, len(arrived), 0)

	head := Header{Length: uint32(len(checkpoint)), Type: FrameCheckpoint}
	equal(t, must(ReadHeader(checkpoint[:7])), Header{})
	equal(t, must(ReadHeader(checkpoint[:8])), head)
	head.Stream = [8]byte(source.Stream)
	equal(t, must(ReadHeader(append(checkpoint, "more"...))), head)
	refuses(t, failed(ReadHeader([]byte("nothing of this kind"))), Malformed)
}

func TestSigningSomewhereElse(t *testing.T) {
	place, author := newPlace(t), must(GenerateKey(MLDSA65))
	source, reader := open(t, place, author, 0, Terms{Window: 10})
	frames := [][]byte{must(source.Data(nil, []byte("a")))}
	content := must(source.Cut(false))
	frames = append(frames, must(source.Data(nil, []byte("b")))) // the stream goes on while somebody signs
	frames = append(frames, must(source.Confirm(must(author.Prove(place, KindCheckpoint, content))))...)
	for _, f := range frames {
		must(reader.Take(f))
	}
	ok(t, reader.Settle())
	equal(t, reader.Proven(), 1)
}

func TestWrongReaders(t *testing.T) {
	place, author, me := newPlace(t), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	source := must(Open(place, author, Terms{Window: 10, Audience: me.Authority(), Until: at(200)}))
	fine := Expect{Author: author.Authority(), Me: me.Authority(), Window: 10}
	must(Read(place, fine, source.Frame))
	refuses(t, failed(Read(place, fine, nil)), Malformed)
	for why, change := range map[Refused]func(e *Expect){
		OtherAuthor:     func(e *Expect) { e.Author = me.Authority() },
		OtherReader:     func(e *Expect) { e.Me = nil },
		OtherInvitation: func(e *Expect) { e.Invitation = must(NewInvitation(place, me, at(200))) },
		WindowTooLarge:  func(e *Expect) { e.Window = 9 },
		Argument:        func(e *Expect) { e.Author = nil },
	} {
		wrong := fine
		change(&wrong)
		refuses(t, failed(Read(place, wrong, source.Frame)), why)
	}
}

func TestInvitations(t *testing.T) {
	place, author, me := newPlace(t), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	invitation := must(NewInvitation(place, me, time.Time{}))
	for _, algorithm := range []Algorithm{AES256GCM, XWing} {
		without := newPlace(t)
		ok(t, without.Without(algorithm))
		refuses(t, failed(Accept(without, invitation.Frame)), UnknownModule)
	}
	refuses(t, failed(Accept(place, must(NewInvitation(place, nil, time.Time{})).Frame)), Anonymous)

	answer := must(Accept(place, invitation.Frame))
	terms := Terms{Window: 10, Until: at(200), Answer: answer}
	source := must(Open(place, author, terms))
	expect := Expect{Author: author.Authority(), Me: me.Authority(), Invitation: invitation, Window: 10}
	reader := must(Read(place, expect, source.Frame))
	equal(t, []bool{source.Encrypted, reader.Encrypted}, []bool{true, true})
	// an answer is for one stream, and the second one would have no key
	refuses(t, failed(Open(place, author, terms)), Argument)

	plain := must(NewInvitationWithoutKey(place, nil, time.Time{}))
	source = must(Open(place, author, Terms{Window: 1, Until: at(200), Answer: must(Accept(place, plain.Frame))}))
	equal(t, source.Encrypted, false)

	for _, frame := range [][]byte{invitation.Frame, plain.Frame} { // ten minutes
		ok(t, place.SetTime(at(700)))
		must(Accept(place, frame))
		ok(t, place.SetTime(at(701)))
		refuses(t, failed(Accept(place, frame)), NotNow)
	}
}

func TestAMessageInTheSameBuffer(t *testing.T) {
	place, author, buffer := newPlace(t), must(GenerateKey(MLDSA65)), make([]byte, 200)
	for _, seal := range []Algorithm{0, AES256GCM} {
		source, reader := open(t, place, author, seal, Terms{Window: 100})
		for i := range 60 { // the message is where the frame begins, or somewhere after that
			message := buffer[i : i+copy(buffer[i:], "a message")]
			frame := must(source.Data(buffer[:0], message))
			if &frame[0] != &buffer[0] {
				t.Fatal("this is another buffer")
			}
			equal(t, string(must(reader.Take(frame)).Message), "a message")
		}
	}
	// if there is no room, the message can be sent again after a checkpoint
	source, _ := open(t, place, author, AES256GCM, Terms{Window: 1})
	must(source.Data(nil, nil))
	message := buffer[:copy(buffer, "a message")]
	refuses(t, failed(source.Data(message[:0], message)), CheckpointDue)
	equal(t, string(message), "a message")
}

// An empty slice of a used buffer points to something. In memory for C, cgo takes this for a mistake and ends the
// program.
func TestAnEmptySliceOfAUsedBuffer(t *testing.T) {
	place, key, empty := newPlace(t), must(GenerateKey(MLDSA65)), []byte("used")[:0]
	for _, signer := range []Signer{key, newElsewhere()} {
		for _, proof := range must(ProveAll(place, signer, KindMessage, [][]byte{empty, empty})) {
			ok(t, place.Verify(signer.Authority(), KindMessage, empty, proof))
		}
	}
	terms := Terms{Window: 10, Audience: empty, Label: empty, CheckpointSigner: empty, Until: at(200)}
	source := must(Open(place, key, terms))
	expect := Expect{Author: key.Authority(), AuthorID: empty, Me: empty, Window: 10, Keep: 1}
	reader := must(Read(place, expect, source.Frame))
	equal(t, len(must(reader.Take(must(source.Data(empty, empty)))).Message), 0)
	must(reader.Take(must(source.Checkpoint(key, true))[0]))
	ok(t, reader.Settle())
	equal(t, must(place.CheckEvidence(key.Authority(), empty, must(reader.Evidence(0, empty)))).Position, 0)
	group := must(Group(1, Absent(must(Threshold(1, empty))), Absent(empty), key))
	ok(t, place.Verify(group.Authority(), KindMessage, empty, must(group.Prove(place, KindMessage, empty))))
	must(NewDigester(place, KindMessage)).Write(empty)
	must(place.ID(empty))
	must(AuthorityOf(MLDSA65, empty))
	must(ProofOf(empty))
	must(ReadHeader(empty))
	grant := must(NewGrant(place, key, empty, at(0), at(200)))
	must(GrantedProof(place, grant, empty, false))
	for i, err := range []error{
		place.Verify(empty, KindMessage, empty, empty),
		failed(place.VerifyDigest(empty, empty, empty)),
		failed(place.CheckEvidence(empty, empty, empty)),
		place.CheckGrant(empty),
		place.Record(empty),
		place.Revoke(empty),
		failed(NewKey(MLDSA65, empty)),
		failed(key.ProveDigest(empty)),
		failed(ReadGrant(empty)),
		failed(Revocation(place, key, empty)),
		failed(RevocationAuthor(empty)),
		failed(Accept(place, empty)),
		failed(Read(place, expect, empty)),
		failed(reader.Take(empty)),
		source.Add(empty),
		failed(source.Confirm(empty)),
	} {
		if err == nil {
			t.Errorf("%d was not refused", i)
		}
	}
}

func TestAfterClose(t *testing.T) {
	place, key, x := newPlace(t), must(GenerateKey(MLDSA65)), []byte("x")
	invitation := must(NewInvitation(place, key, at(200)))
	answer, unused := must(Accept(place, invitation.Frame)), must(Accept(place, invitation.Frame))
	source := must(Open(place, key, Terms{Until: at(200), Answer: answer}))
	expect := Expect{Author: key.Authority(), Me: key.Authority(), Invitation: invitation}
	reader, digester := must(Read(place, expect, source.Frame)), must(NewDigester(place, KindMessage))
	for _, one := range []interface{ Close() }{invitation, answer, unused, source, reader, digester} {
		one.Close()
		one.Close()
	}
	public := must(Open(place, key, Terms{Window: 10, Until: at(200)}))
	expect.Window = 10
	closed, handedOver := must(GenerateKey(Ed25519)), must(GenerateKey(Ed25519))
	closed.Close()
	must(handedOver.Shared(place, 10))
	nowhere := newPlace(t)
	nowhere.Close()
	for i, err := range []error{
		failed(Read(place, expect, public.Frame)), // this one does not answer the invitation
		failed(Open(place, key, Terms{Until: at(200), Answer: unused})),
		failed(source.Data(nil, x)),
		source.Add(x),
		failed(source.Checkpoint(key, false)),
		failed(source.Confirm(x)),
		source.PutBack(),
		failed(source.End()),
		failed(reader.Take(x)),
		reader.Settle(),
		failed(reader.Evidence(0, nil)),
		failed(digester.Write(x)),
		failed(digester.Finish()),
		failed(closed.Prove(place, KindMessage, x)),
		failed(handedOver.Prove(place, KindMessage, x)),
		failed(handedOver.ProveDigest(x)),
		failed(handedOver.Shared(place, 10)),
		failed(ProveAll(place, handedOver, KindMessage, [][]byte{x, x})),
		nowhere.SetTime(at(1)),
		nowhere.Verify(x, KindMessage, x, x),
		failed(key.Prove(nowhere, KindMessage, x)),
		failed(NewGrant(nowhere, key, x, at(0), at(200))),
		failed(NewInvitation(nowhere, key, time.Time{})),
		failed(Open(nowhere, key, Terms{Until: at(200)})),
	} {
		if err != Argument {
			t.Errorf("%d: %v", i, err)
		}
	}
	equal(t, reader.Proven(), 0)
	equal(t, reader.Ended(), false)
	equal(t, nowhere.Time(), at(0))
	source.Room()
	runtime.GC() // releases what the other tests have left, while this one is still running
}

// Some calls use an object up. If several goroutines do that at the same moment, only one of them gets it.
func TestUsedUpOnce(t *testing.T) {
	place, me := newPlace(t), must(GenerateKey(Ed25519))
	invitation := must(NewInvitation(place, me, at(200)))
	for range 1000 {
		answer, key := must(Accept(place, invitation.Frame)), must(GenerateKey(Ed25519))
		digester := must(NewDigester(place, KindMessage))
		for _, use := range []func() error{
			func() error { return failed(Open(place, me, Terms{Until: at(200), Answer: answer})) },
			func() error { return failed(key.Shared(place, 10)) },
			func() error { return failed(digester.Finish()) },
		} {
			begin, results := make(chan bool), make(chan error)
			for range 8 {
				go func() {
					<-begin
					results <- use()
				}()
			}
			close(begin)
			fine := 0
			for range 8 {
				if err := <-results; err == nil {
					fine++
				} else {
					refuses(t, err, Argument)
				}
			}
			equal(t, fine, 1)
		}
	}
}

// The keys are in a hapterond. This process never sees them.
func TestOtherProcess(t *testing.T) {
	if os.Getenv("HAPTEROND") == "" {
		t.Skip("HAPTEROND and HAPTERON, the paths of the two programs, are not set")
	}
	folder := must(os.MkdirTemp("/tmp", "hapteron")) // the path of a socket has to be short
	t.Cleanup(func() { os.RemoveAll(folder) })
	file, socket := filepath.Join(folder, "key"), filepath.Join(folder, "socket")
	said := must(exec.Command(os.Getenv("HAPTERON"), "keygen", "ml-dsa-65", file).Output())
	authority := must(hex.DecodeString(strings.TrimSpace(string(said))))
	server := exec.Command(os.Getenv("HAPTEROND"), "test", socket, "main="+file)
	ok(t, server.Start())
	t.Cleanup(func() {
		server.Process.Kill()
		server.Wait()
	})
	key, err := RemoteKey(socket, "main")
	for begin := time.Now(); err != nil && time.Since(begin) < 10*time.Second; key, err = RemoteKey(socket, "main") {
		time.Sleep(10 * time.Millisecond)
	}
	ok(t, err)
	place, x := must(NewPlace("test", SHA256, "")), []byte("x")
	equal(t, key.Authority(), authority)
	ok(t, place.Verify(authority, KindMessage, x, must(key.Prove(place, KindMessage, x))))
	refuses(t, failed(key.Prove(place, KindRevoke, x)), NotAllowed)
	refuses(t, failed(key.Prove(must(NewPlace("elsewhere", SHA256, "")), KindMessage, x)), OtherPlace)

	contents := make([][]byte, 500)
	for i := range contents {
		contents[i] = fmt.Append(nil, i)
	}
	for i, proof := range must(ProveAll(place, key, KindMessage, contents)) {
		ok(t, place.Verify(authority, KindMessage, contents[i], proof))
	}
	alone := must(RemoteKeyAlone(socket, "main"))
	for i, proof := range must(ProveAll(place, alone, KindMessage, contents[:3])) {
		ok(t, place.Verify(authority, KindMessage, contents[i], proof))
		equal(t, len(proof), 3310) // this is no list, because it has only one byte more than the signature
	}
	equal(t, must(OpenKey(file)).Authority(), authority)

	source := must(Open(place, key, Terms{Window: 1000, Until: time.Now().Add(time.Minute)}))
	reader := must(Read(place, Expect{Author: authority, Window: 1000}, source.Frame))
	for i := range 1000 {
		must(reader.Take(must(source.Data(nil, fmt.Append(nil, i)))))
	}
	must(reader.Take(must(source.Checkpoint(key, true))[0]))
	ok(t, reader.Settle())
	equal(t, reader.Proven(), 1000)
}

func BenchmarkMessage(b *testing.B) {
	place, author, me := must(NewPlace("bench", SHA256, "")), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	invitation, until := must(NewInvitation(place, me, time.Time{})), time.Now().Add(time.Hour)
	source := must(Open(place, author, Terms{Until: until, Answer: must(Accept(place, invitation.Frame))}))
	expect := Expect{Author: author.Authority(), Me: me.Authority(), Invitation: invitation}
	reader := must(Read(place, expect, source.Frame))
	message, buffer := make([]byte, 100), []byte(nil)
	b.ReportAllocs()
	for b.Loop() {
		buffer = must(source.Data(buffer[:0], message))
		must(reader.Take(buffer))
	}
}
