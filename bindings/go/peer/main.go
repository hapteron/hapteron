// One side of a stream, for bindings/interop.py. The programs of all languages do the same.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"hapteron"
)

const count = 100

var in = bufio.NewReaderSize(os.Stdin, 1<<20)

func must[T any](v T, err error) T {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return v
}

func say(b []byte) { fmt.Println(hex.EncodeToString(b)) }

func hear() []byte {
	line, _ := in.ReadString('\n')
	return must(hex.DecodeString(strings.TrimSpace(line)))
}

func write(place *hapteron.Place, anyOrder bool, seal hapteron.Algorithm, window uint32) {
	answer := must(hapteron.Accept(place, hear()))
	author := must(hapteron.GenerateKey(hapteron.MLDSA65))
	source := must(hapteron.Open(place, author, hapteron.Terms{
		AnyOrder: anyOrder, Window: window, Label: []byte("peer"), Until: time.Now().Add(10 * time.Minute), Answer: answer,
	}))
	say(author.Authority())
	say(source.Frame)
	checkpoint := func(last bool) {
		for _, f := range must(source.Checkpoint(author, last)) {
			say(f)
		}
	}
	for i := range count {
		if source.Room() == 0 {
			checkpoint(false)
		}
		message := fmt.Append(nil, "message ", i)
		if anyOrder && seal == 0 {
			must(0, source.Add(message))
		} else {
			say(must(source.Data(nil, message)))
		}
	}
	if window > 0 {
		checkpoint(true)
	} else {
		say(must(source.End()))
	}
}

func read(place *hapteron.Place, anyOrder bool, seal hapteron.Algorithm, window uint32) {
	me := must(hapteron.GenerateKey(hapteron.Ed25519))
	invitation := must(hapteron.NewInvitationWithoutKey(place, me, time.Time{}))
	if seal != 0 {
		offer := hapteron.Offer{Seal: seal, Agreement: hapteron.XWing}
		invitation = must(hapteron.NewInvitation(place, me, time.Time{}, offer))
	}
	say(invitation.Frame)
	expect := hapteron.Expect{Author: hear(), Me: me.Authority(), Invitation: invitation, Window: window, Keep: 10}
	reader := must(hapteron.Read(place, expect, hear()))
	n, kept := 0, []byte(nil)
	for frame := hear(); len(frame) > 0; frame = hear() {
		original := bytes.Clone(frame)
		e := must(reader.Take(frame))
		if e.Kind == hapteron.EventCheckpoint {
			must(0, reader.Settle())
		}
		if len(e.Message) == 0 {
			continue
		}
		if string(e.Message) != fmt.Sprint("message ", e.Position) {
			must(0, fmt.Errorf("another message: %q", e.Message))
		}
		n++
		if e.Position == 17 && anyOrder {
			kept = original
		}
	}
	fmt.Printf("%d messages, %d proven, label %s\n", n, reader.Proven(), reader.Label)
	if window > 0 {
		say(must(reader.Evidence(17, kept)))
	} else {
		say(nil)
	}
}

func main() {
	place := must(hapteron.NewPlace("peer", hapteron.SHA256, ""))
	number := func(i int) int { return must(strconv.Atoi(os.Args[i])) }
	switch os.Args[1] {
	case "write":
		write(place, number(2) == 1, hapteron.Algorithm(number(3)), uint32(number(4)))
	case "read":
		read(place, number(2) == 1, hapteron.Algorithm(number(3)), uint32(number(4)))
	default:
		author, evidence := hear(), hear()
		fmt.Println("position", must(place.CheckEvidence(author, []byte("message 17"), evidence)).Position)
	}
}
