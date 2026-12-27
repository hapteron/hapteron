package hapteron

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"math/rand"
	"path/filepath"
	"runtime"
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

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refuses(t *testing.T, err error, why ...Refused) {
	t.Helper()
	var r Refused
	if !errors.As(err, &r) || len(why) > 0 && r != why[0] {
		t.Fatalf("not refused as expected: %v", err)
	}
}

func at(seconds int64) time.Time { return time.Unix(seconds, 0) }

func newPlace(t *testing.T) *Place {
	place := must(NewPlace("test", SHA256, ""))
	place.SetTime(at(100))
	return place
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
		private := must(NewPrivateKey(algorithm))
		key := must(NewKey(algorithm, private))
		if !bytes.Equal(key.Authority(), must(NewKey(algorithm, private)).Authority()) {
			t.Fatal("another authority")
		}
		proof := must(key.Prove(place, KindMessage, x))
		ok(t, place.Verify(key.Authority(), KindMessage, x, proof))
		refuses(t, place.Verify(key.Authority(), KindMessage, []byte("y"), proof), BadSignature)
		refuses(t, place.Verify(key.Authority(), KindOpen, x, proof), BadSignature)
		refuses(t, must(NewPlace("elsewhere", SHA256, "")).Verify(key.Authority(), KindMessage, x, proof), BadSignature)
		careful := must(NewPlace("test", SHA256, ""))
		ok(t, careful.Without(algorithm))
		refuses(t, careful.Verify(key.Authority(), KindMessage, x, proof), UnknownModule)
		key.Close()
		_, err := key.Prove(place, KindMessage, x)
		refuses(t, err, Argument)
	}
	_, err := NewKey(1, x)
	refuses(t, err, UnknownModule)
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
		}
	}
	if len(outside.signed) != 1 || outside.signed[0] != KindList {
		t.Fatal(outside.signed)
	}
	var group sync.WaitGroup
	for i := range 200 {
		group.Add(1)
		go func() {
			defer group.Done()
			content := fmt.Append(nil, "from goroutine ", i)
			if err := place.Verify(shared.Authority(), KindMessage, content, must(shared.Prove(place, KindMessage, content))); err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
}

func TestCombined(t *testing.T) {
	place, x := newPlace(t), []byte("x")
	main, other := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	both, one := must(Group(2, main, other)), must(Group(1, Absent(main.Authority()), other))
	if !bytes.Equal(both.Authority(), must(Threshold(2, main.Authority(), other.Authority()))) || len(must(place.ID(both.Authority()))) != 32 {
		t.Fatal("another authority")
	}
	ok(t, place.Verify(both.Authority(), KindMessage, x, must(both.Prove(place, KindMessage, x))))
	ok(t, place.Verify(one.Authority(), KindMessage, x, must(one.Prove(place, KindMessage, x))))
	refuses(t, place.Verify(both.Authority(), KindMessage, x, must(one.Prove(place, KindMessage, x))), TooFew)

	worker := must(Limited(place, KindMessage, other))
	grant := must(NewGrant(place, main, worker.Authority(), at(50), at(150)))
	shown, short := Granted(grant, worker), GrantedAndRecorded(grant, worker)
	verify := func(s Signer, kind Kind) error {
		return place.Verify(main.Authority(), kind, x, must(s.Prove(place, kind, x)))
	}
	ok(t, verify(shown, KindMessage))
	refuses(t, verify(shown, KindOpen), NotAllowed)
	refuses(t, verify(short, KindMessage))
	ok(t, place.Record(grant))
	ok(t, verify(short, KindMessage))
	if n := len(must(short.Prove(place, KindMessage, x))); n > 200 {
		t.Fatal(n)
	}
	place.SetTime(at(151))
	refuses(t, verify(shown, KindMessage), NotNow)
	place.SetTime(at(100))
	refuses(t, place.Revoke(main.Authority(), KindGrant, grant.Content, must(Revocation(place, other, KindGrant, grant.Content))))
	ok(t, place.Revoke(main.Authority(), KindGrant, grant.Content, must(Revocation(place, main, KindGrant, grant.Content))))
	refuses(t, verify(shown, KindMessage), Revoked)
	refuses(t, verify(short, KindMessage), Revoked)
}

func TestTheEndOfEverything(t *testing.T) {
	main, other, x := must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519)), []byte("x")
	file := filepath.Join(t.TempDir(), "store")
	var before Signer
	for range 3 {
		place := must(NewPlace("test", SHA256, file))
		place.SetTime(at(100))
		verify := func(s Signer) error {
			return place.Verify(main.Authority(), KindMessage, x, must(s.Prove(place, KindMessage, x)))
		}
		if before == nil {
			before = Granted(must(NewGrant(place, main, other.Authority(), at(0), at(200))), other)
			ok(t, verify(before))
			ok(t, place.RevokeAll(main.Authority(), must(RevocationOfAll(place, main))))
		}
		refuses(t, verify(before))
		ok(t, verify(Granted(must(NewGrant(place, main, other.Authority(), at(0), at(200))), other)))
		place.Close()
	}
	_, err := NewPlace("test", SHA256, "/nowhere/at/all")
	refuses(t, err, File)
}

func TestStreams(t *testing.T) {
	for _, c := range []struct {
		name     string
		anyOrder bool
		seal     Algorithm
		window   uint32
	}{
		{"for everybody, in order", false, 0, 50},
		{"for everybody, any order", true, 0, 50},
		{"encrypted, with checkpoints", false, AES256GCM, 50},
		{"tags, in order", false, HMACSHA256, 0},
		{"tags, any order", true, AES256GMAC, 0},
		{"encrypted, any order", true, ChaCha20Poly1305, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			place, author, me := newPlace(t), newElsewhere(), must(GenerateKey(Ed25519))
			var offers []Offer
			if c.seal != 0 {
				offers = []Offer{{c.seal, XWing}, {AES256GCM, MLKEM768}}
			}
			invitation := must(NewInvitation(place, me, at(200), offers...))
			answer := must(Accept(place, invitation.Frame))
			if !bytes.Equal(answer.Reader, me.Authority()) {
				t.Fatal("another reader")
			}
			source := must(Open(place, author, Terms{
				AnyOrder: c.anyOrder, Window: c.window, Label: []byte("test"), Until: at(200), Introduce: true, Answer: answer,
			}))
			expect := Expect{Author: me.Authority(), Me: me.Authority(), Invitation: invitation, Window: c.window, Keep: 10}
			_, err := Read(place, expect, source.Frame)
			refuses(t, err, OtherAuthor)
			expect.Author, expect.AuthorID = nil, must(place.ID(author.Authority()))
			reader := must(Read(place, expect, source.Frame))
			if !bytes.Equal(reader.Author, author.Authority()) || !bytes.Equal(reader.Stream, must(source.Stream())) || string(reader.Label) != "test" {
				t.Fatal("another stream")
			}

			apart := c.anyOrder && c.seal == 0
			var frames [][]byte
			deliver := func(last bool) {
				author.broken = true
				if _, err := source.Checkpoint(author, last); err == nil {
					t.Fatal("nobody signed this")
				}
				author.broken = false
				all := must(source.Checkpoint(author, last))
				if e := must(reader.Take(all[0])); e.Kind != EventCheckpoint {
					t.Fatal(e)
				}
				ok(t, reader.Settle())
				frames = append(frames, all[1:]...)
			}
			var buffer []byte
			for i := range uint64(120) {
				message := fmt.Append(nil, "message ", i)
				if source.Room() == 0 {
					deliver(false)
					if !apart && reader.Proven() != i {
						t.Fatal(reader.Proven())
					}
				}
				if apart {
					ok(t, source.Add(message))
					continue
				}
				buffer = must(source.Data(buffer[:0], message))
				again, damaged := bytes.Clone(buffer), bytes.Clone(buffer)
				damaged[len(damaged)-1] ^= 1
				if c.seal != 0 {
					_, err := reader.Take(damaged)
					refuses(t, err, BadTag)
				}
				e := must(reader.Take(buffer))
				if (e.Kind == EventMessage) != (c.seal != 0) || e.Position != i || !bytes.Equal(e.Message, message) {
					t.Fatal(e)
				}
				_, err := reader.Take(again)
				refuses(t, err, Repeated)
			}
			if c.window == 0 {
				if e := must(reader.Take(must(source.End()))); e.Kind != EventEnd {
					t.Fatal(e)
				}
				return
			}
			deliver(!apart)
			var kept []byte
			if apart {
				rand.Shuffle(len(frames), func(i, j int) { frames[i], frames[j] = frames[j], frames[i] })
				for _, f := range frames {
					copy := bytes.Clone(f)
					e := must(reader.Take(f))
					if e.Kind != EventMessage || string(e.Message) != fmt.Sprint("message ", e.Position) {
						t.Fatal(e)
					}
					if e.Position == 77 {
						kept = copy
					}
				}
			} else if reader.Proven() != 120 {
				t.Fatal(reader.Proven())
			}
			evidence := must(reader.Evidence(77, kept))
			shown := must(place.CheckEvidence(author.Authority(), []byte("message 77"), evidence))
			if shown.Position != 77 || !bytes.Equal(shown.Stream, reader.Stream) || string(shown.Label) != "test" {
				t.Fatal(shown)
			}
			_, err = place.CheckEvidence(author.Authority(), []byte("message 78"), evidence)
			refuses(t, err)
			ok(t, place.Revoke(author.Authority(), KindOpen, source.Content, must(Revocation(place, author, KindOpen, source.Content))))
			_, err = place.CheckEvidence(author.Authority(), []byte("message 77"), evidence)
			refuses(t, err, Revoked)
			source.Close()
			reader.Close()
			_, err = source.Data(nil, nil)
			refuses(t, err)
		})
	}
	runtime.GC() // releases the rest while the tests are still running
}

func BenchmarkMessage(b *testing.B) {
	place, author, me := must(NewPlace("bench", SHA256, "")), must(GenerateKey(MLDSA65)), must(GenerateKey(Ed25519))
	invitation := must(NewInvitation(place, me, time.Now().Add(time.Hour), Offer{AES256GCM, XWing}))
	source := must(Open(place, author, Terms{Until: time.Now().Add(time.Hour), Answer: must(Accept(place, invitation.Frame))}))
	reader := must(Read(place, Expect{Author: author.Authority(), Me: me.Authority(), Invitation: invitation}, source.Frame))
	message, buffer := make([]byte, 100), []byte(nil)
	b.ReportAllocs()
	for b.Loop() {
		buffer = must(source.Data(buffer[:0], message))
		must(reader.Take(buffer))
	}
}
