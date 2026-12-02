package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/store"
)

type clock struct{ ms int64 }

func (c *clock) now() time.Time { return time.UnixMilli(c.ms) }

func testStore(t testing.TB) (*vtdb.DB, *store.Store, *clock) {
	t.Helper()
	c := &clock{ms: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC).UnixMilli()}
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "a.vtdb"), &vtdb.Options{PageSize: 512, NoSync: true, KeepRecent: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db, store.New(db, &store.Options{Now: c.now}), c
}

func exec(t testing.TB, s *store.Store, src string, cmds ...[]string) {
	t.Helper()
	if _, err := s.Exec(src, cmds); err != nil {
		t.Fatal(err)
	}
}

func roundTrip(t testing.TB, b Bundle) Bundle {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	out, err := DecodeBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSignVerify(t *testing.T) {
	key, seed, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseKey(seed)
	if err != nil || !bytes.Equal(again, key) {
		t.Fatal("seed round trip")
	}
	r := Root{Txid: 42, Time: time.UnixMilli(1764666000123)}
	r.RootHash[0] = 7
	s := Sign(key, r)
	pub := key.Public().(ed25519.PublicKey)
	if err := s.Verify(pub); err != nil {
		t.Fatal(err)
	}
	other, _, _ := GenerateKey()
	if err := s.Verify(other.Public().(ed25519.PublicKey)); !errors.Is(err, ErrBadSignature) {
		t.Fatal("verified against the wrong trusted key")
	}
	for _, mut := range []func(*Signed){
		func(s *Signed) { s.Txid++ },
		func(s *Signed) { s.RootHash[31] ^= 1 },
		func(s *Signed) { s.Time = s.Time.Add(time.Millisecond) },
		func(s *Signed) { s.Signature = append([]byte{}, s.Signature...); s.Signature[0] ^= 1 },
	} {
		c := s
		mut(&c)
		if err := c.Verify(nil); err == nil {
			t.Fatal("a changed root still verifies")
		}
	}
	back, err := s.ToJSON().FromJSON()
	if err != nil || back.Verify(pub) != nil {
		t.Fatalf("JSON round trip: %v", err)
	}
	j := s.ToJSON()
	j.Time = "2020-01-01T00:00:00.000Z"
	if _, err := j.FromJSON(); err == nil {
		t.Fatal("displayed time differs from signed time")
	}
}

// End to end: proofs for a string, a hash field, a missing key, a missing
// field and a key in a past (retained) commit verify offline to the truth,
// including who wrote each value.
func TestBundles(t *testing.T) {
	db, s, clk := testStore(t)
	key, _, _ := GenerateKey()
	pub := key.Public().(ed25519.PublicKey)
	for i := 0; i < 60; i++ {
		exec(t, s, "site", []string{"HINCRBY", "vt3:2026-12-02", fmt.Sprint("src:", i%7), "1"})
	}
	exec(t, s, "admin", []string{"SET", "note", "hello", "EX", "100"})
	f := func(s string) *string { return &s }
	cases := []struct {
		key   string
		field *string
		want  store.KeyFacts
	}{
		{"note", nil, store.KeyFacts{Exists: true, Type: "string", HasValue: true, Value: "hello"}},
		{"vt3:2026-12-02", f("src:3"), store.KeyFacts{Exists: true, Type: "hash", HasValue: true, Value: "9"}},
		{"vt3:2026-12-02", f("src:99"), store.KeyFacts{Exists: true, Type: "hash"}},
		{"vt3:2026-12-02", nil, store.KeyFacts{Exists: true, Type: "hash"}},
		{"nope", nil, store.KeyFacts{}},
		{"nope", f("x"), store.KeyFacts{}},
	}
	for _, c := range cases {
		kp, err := s.Prove(0, c.key, c.field)
		if err != nil {
			t.Fatal(err)
		}
		_, facts, err := roundTrip(t, NewBundle(key, kp)).Verify(pub)
		if err != nil {
			t.Fatalf("%s: %v", c.key, err)
		}
		if facts.Exists != c.want.Exists || facts.Type != c.want.Type || facts.HasValue != c.want.HasValue || facts.Value != c.want.Value {
			t.Fatalf("%s %v: got %+v", c.key, c.field, facts)
		}
	}
	kp, _ := s.Prove(0, "note", nil)
	_, facts, _ := NewBundle(key, kp).Verify(pub)
	if facts.ValueBy.Source != "admin" || facts.Expires.IsZero() || facts.ExpiredAt(clk.now()) || !facts.ExpiredAt(clk.now().Add(100*time.Second)) {
		t.Fatalf("provenance/expiry: %+v", facts)
	}
	// A past commit: retained by the daily snapshot on the next day.
	var dayEnd uint64
	_ = db.View(func(tx *vtdb.Tx) error { dayEnd = tx.Txid(); return nil })
	clk.ms += 24 * 3600 * 1000
	exec(t, s, "site", []string{"HINCRBY", "vt3:2026-12-02", "src:3", "100"})
	kp, err := s.Prove(dayEnd, "vt3:2026-12-02", f("src:3"))
	if err != nil {
		t.Fatal(err)
	}
	signed, facts, err := roundTrip(t, NewBundle(key, kp)).Verify(pub)
	if err != nil || facts.Value != "9" || signed.Txid != dayEnd {
		t.Fatalf("past commit: %+v %v", facts, err)
	}
	if _, err := s.Prove(dayEnd-1, "note", nil); !errors.Is(err, vtdb.ErrNoSnapshot) {
		t.Fatalf("unretained commit: %v", err)
	}
}

// Changing anything in a bundle makes it fail, or (for a field that doesn't
// matter to the answer) still give the true answer.
func TestBundleTampering(t *testing.T) {
	_, s, _ := testStore(t)
	key, _, _ := GenerateKey()
	pub := key.Public().(ed25519.PublicKey)
	for i := 0; i < 40; i++ {
		exec(t, s, "site", []string{"HINCRBY", "h", fmt.Sprint("f", i), fmt.Sprint(i)})
	}
	f := "f7"
	kp, _ := s.Prove(0, "h", &f)
	raw, _ := json.Marshal(NewBundle(key, kp))
	flips, rejected := 0, 0
	for i := range raw {
		for _, x := range []byte{0x01, 0x20} {
			mut := append([]byte{}, raw...)
			mut[i] ^= x
			flips++
			b, err := DecodeBundle(mut)
			if err != nil {
				rejected++
				continue
			}
			_, facts, err := b.Verify(pub)
			if err != nil {
				rejected++
				continue
			}
			// Accepted: must be the truth about the key and field it names.
			exists := b.Key == "h"
			wantVal, hasVal := "", false
			if exists && b.Field != nil {
				var n int
				if _, err := fmt.Sscanf(*b.Field, "f%d", &n); err == nil && fmt.Sprint("f", n) == *b.Field && n < 40 {
					wantVal, hasVal = fmt.Sprint(n), true
				}
			}
			if facts.Exists != exists || facts.HasValue != hasVal || facts.Value != wantVal {
				t.Fatalf("byte %d ^ %#x: accepted a wrong answer (%q %v %+v)", i, x, b.Key, b.Field, facts)
			}
		}
	}
	t.Logf("%d single-byte changes, %d rejected, the rest still prove the truth", flips, rejected)
}

func TestCheckHistory(t *testing.T) {
	key, _, _ := GenerateKey()
	mk := func(txid uint64, b byte) Signed {
		r := Root{Txid: txid, Time: time.Now()}
		r.RootHash[0] = b
		return Sign(key, r)
	}
	published := []Signed{mk(10, 1), mk(20, 2), mk(30, 3)}
	if m, err := CheckHistory(published, mk(40, 4), []Signed{mk(20, 2), mk(30, 3)}); err != nil || len(m) != 1 || m[0] != 10 {
		t.Fatalf("clean history: %v %v", m, err)
	}
	if _, err := CheckHistory(published, mk(25, 9), nil); err == nil {
		t.Fatal("rollback not caught")
	}
	if _, err := CheckHistory(published, mk(40, 4), []Signed{mk(20, 9)}); err == nil {
		t.Fatal("edited retained commit not caught")
	}
	if _, err := CheckHistory(published, mk(30, 8), nil); err == nil {
		t.Fatal("current commit with a different root not caught")
	}
}
