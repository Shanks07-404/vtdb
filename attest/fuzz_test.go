package attest

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
)

// FuzzBundle feeds arbitrary JSON to the offline verifier (decoder, signature,
// Merkle proofs, record decoding). It must never panic, and whatever it
// accepts under the trusted key must be the truth about the key it names.
func FuzzBundle(f *testing.F) {
	_, s, _ := testStore(f)
	key, _, _ := GenerateKey()
	pub := key.Public().(ed25519.PublicKey)
	for i := 0; i < 40; i++ {
		exec(f, s, "site", []string{"HINCRBY", "h", fmt.Sprint("f", i), fmt.Sprint(i)})
	}
	exec(f, s, "admin", []string{"SET", "s", "str"})
	fld := func(x string) *string { return &x }
	for _, c := range []struct {
		k string
		f *string
	}{{"h", fld("f7")}, {"h", fld("zz")}, {"h", nil}, {"s", nil}, {"s", fld("x")}, {"none", nil}} {
		kp, err := s.Prove(0, c.k, c.f)
		if err != nil {
			f.Fatal(err)
		}
		raw, _ := json.Marshal(NewBundle(key, kp))
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		b, err := DecodeBundle(data)
		if err != nil {
			return
		}
		_, facts, err := b.Verify(pub)
		if err != nil {
			return
		}
		var exists, hasVal bool
		var typ, val string
		switch b.Key {
		case "h":
			exists, typ = true, "hash"
			if b.Field != nil {
				var n int
				if _, err := fmt.Sscanf(*b.Field, "f%d", &n); err == nil && fmt.Sprint("f", n) == *b.Field && n < 40 {
					hasVal, val = true, fmt.Sprint(n)
				}
			}
		case "s":
			exists, typ = true, "string"
			if b.Field == nil {
				hasVal, val = true, "str"
			}
		}
		if facts.Exists != exists || facts.Type != typ || facts.HasValue != hasVal || facts.Value != val {
			t.Fatalf("accepted a wrong answer for %q %v: %+v", b.Key, b.Field, facts)
		}
	})
}
