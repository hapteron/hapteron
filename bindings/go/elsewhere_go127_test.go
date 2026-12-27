//go:build go1.27

package hapteron

import "crypto/mldsa"

func newElsewhere() *elsewhere {
	key := must(mldsa.GenerateKey(mldsa.MLDSA65()))
	sign := func(place *Place, kind Kind, content []byte) ([]byte, error) {
		return key.Sign(nil, must(place.Digest(kind, content)), &mldsa.Options{})
	}
	return &elsewhere{public: key.PublicKey().Bytes(), sign: sign}
}
