package hapteron

// #include <stddef.h>
// #include <stdint.h>
import "C"

import (
	"runtime/cgo"
	"unsafe"
)

// hapteronCheck is what the library calls for an algorithm from [Place.WithSignature].
//
//export hapteronCheck
func hapteronCheck(context C.uintptr_t, key *C.uint8_t, keyLength C.size_t, digest *C.uint8_t, digestLength C.size_t,
	signature *C.uint8_t, signatureLength C.size_t) (answer C.int32_t) {
	defer func() {
		if recover() != nil { // a panic cannot pass through the library
			answer = 0
		}
	}()
	copied := func(p *C.uint8_t, n C.size_t) []byte { return C.GoBytes(unsafe.Pointer(p), C.int(n)) }
	check := cgo.Handle(context).Value().(func(public, digest, signature []byte) bool)
	if check(copied(key, keyLength), copied(digest, digestLength), copied(signature, signatureLength)) {
		return 1
	}
	return 0
}

//export hapteronRelease
func hapteronRelease(context C.uintptr_t) { cgo.Handle(context).Delete() }
