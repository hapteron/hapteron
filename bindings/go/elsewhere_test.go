//go:build !go1.27

package hapteron

// Older versions of Go have no ML-DSA, so the library signs after all.
func newElsewhere() *elsewhere {
	key := must(GenerateKey(MLDSA65))
	sign := func(place *Place, kind Kind, content []byte) ([]byte, error) {
		return must(key.Prove(place, kind, content))[1:], nil
	}
	return &elsewhere{public: key.Authority()[5:], sign: sign}
}
