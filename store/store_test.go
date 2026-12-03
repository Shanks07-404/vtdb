package store

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
)

func newTest(t *testing.T) (*Store, *clock) {
	t.Helper()
	c := &clock{ms: 1_700_000_000_000}
	db, s := openStore(t, filepath.Join(t.TempDir(), "s.vtdb"), 4096, c)
	t.Cleanup(func() { db.Close() })
	return s, c
}

func run(t *testing.T, s *Store, src string, cmds ...[]string) []Reply {
	t.Helper()
	out, err := s.Exec(src, cmds)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func c(a ...string) []string { return a }

// The portfolio's three call patterns, end to end.
func TestPortfolioPatterns(t *testing.T) {
	s, clk := newTest(t)
	day := "vt3:2026-12-02"
	got := run(t, s, "site", c("HINCRBY", day, "src:direct", "1"), c("HINCRBY", day, "open:projects", "2"), c("EXPIRE", day, "34560000"))
	want := []Reply{{Val: int64(1)}, {Val: int64(2)}, {Val: int64(1)}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("increment: %#v", got)
	}
	got = run(t, s, "site", c("HLEN", day), c("HGETALL", day), c("HGETALL", "vt3:2026-12-01"))
	want = []Reply{{Val: int64(2)}, {Val: []string{"open:projects", "2", "src:direct", "1"}}, {Val: []string{}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("read: %#v", got)
	}
	rl := "vt3:rl:abc"
	for i := int64(1); i <= 3; i++ {
		got = run(t, s, "site", c("SET", rl, "0", "EX", "60", "NX"), c("INCR", rl))
		if got[1].Val != i {
			t.Fatalf("hit %d: %#v", i, got)
		}
	}
	clk.ms += 60_000
	got = run(t, s, "site", c("SET", rl, "0", "EX", "60", "NX"), c("INCR", rl), c("TTL", rl))
	if !reflect.DeepEqual(got, []Reply{{Val: "OK"}, {Val: int64(1)}, {Val: int64(60)}}) {
		t.Fatalf("window reset: %#v", got)
	}
}

// Every value written records its source and commit time.
func TestProvenance(t *testing.T) {
	s, clk := newTest(t)
	run(t, s, "site", c("HINCRBY", "h", "a", "1"), c("SET", "s", "x"))
	t1 := clk.ms
	clk.ms += 1000
	run(t, s, "admin", c("HINCRBY", "h", "b", "1"), c("EXPIRE", "s", "100"))
	t2 := clk.ms
	type rec struct {
		kind  byte
		key   string
		field string
		st    Stamp
	}
	var got []rec
	if err := s.Records(func(r Record) bool {
		if r.Kind == 's' || r.Kind == 'h' || r.Kind == 'm' {
			got = append(got, rec{r.Kind, r.Key, r.Field, r.Stamp})
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	want := []rec{
		{'h', "h", "a", Stamp{"site", t1}},
		{'h', "h", "b", Stamp{"admin", t2}},
		{'m', "h", "", Stamp{"site", t1}},  // HINCRBY on an existing hash leaves its metadata alone
		{'m', "s", "", Stamp{"admin", t2}}, // EXPIRE rewrote the metadata
		{'s', "s", "", Stamp{"site", t1}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stamps:\n got %+v\nwant %+v", got, want)
	}
	if _, err := s.Exec("Bad Source!", [][]string{c("PING")}); err == nil {
		t.Fatal("invalid source accepted")
	}
}

// Keys and fields can't collide through the encoding, and a hash's prefix
// scan never picks up a longer key's fields.
func TestEncodingIsPrefixFree(t *testing.T) {
	s, _ := newTest(t)
	run(t, s, "site", c("HINCRBY", "ab", "c", "1"), c("HINCRBY", "a", "bc", "2"), c("HINCRBY", "a", "b", "3"), c("HINCRBY", "", "x", "4"))
	got := run(t, s, "site", c("HGETALL", "a"), c("HGETALL", "ab"), c("HGETALL", ""), c("HLEN", "a"))
	want := []Reply{{Val: []string{"b", "3", "bc", "2"}}, {Val: []string{"c", "1"}}, {Val: []string{"x", "4"}}, {Val: int64(2)}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
}

func TestSetReplacesHash(t *testing.T) {
	s, _ := newTest(t)
	run(t, s, "site", c("HINCRBY", "k", "f", "1"), c("EXPIRE", "k", "100"), c("SET", "k", "v", "KEEPTTL"))
	got := run(t, s, "site", c("GET", "k"), c("HLEN", "k"), c("TTL", "k"))
	if !reflect.DeepEqual(got, []Reply{{Val: "v"}, {Err: errWrongType}, {Val: int64(100)}}) {
		t.Fatalf("%#v", got)
	}
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
}

func TestTTLRounding(t *testing.T) {
	s, clk := newTest(t)
	run(t, s, "site", c("SET", "k", "v", "PX", "10499"))
	if r := run(t, s, "site", c("TTL", "k"))[0].Val; r != int64(10) {
		t.Fatalf("10499 ms -> %v, want 10", r)
	}
	clk.ms += 9999 // 500 ms left
	if r := run(t, s, "site", c("TTL", "k"))[0].Val; r != int64(1) {
		t.Fatalf("500 ms -> %v, want 1", r)
	}
	clk.ms += 499 // 1 ms left
	if r := run(t, s, "site", c("TTL", "k"))[0].Val; r != int64(0) {
		t.Fatalf("1 ms -> %v, want 0", r)
	}
	clk.ms++
	if r := run(t, s, "site", c("TTL", "k"), c("GET", "k")); r[0].Val != int64(-2) || r[1].Val != nil {
		t.Fatalf("expired: %#v", r)
	}
}

// Lazy expiry deletes on touch; the sweeper deletes the rest in time order.
func TestLazyExpiryAndSweep(t *testing.T) {
	s, clk := newTest(t)
	for i := 0; i < 2500; i++ {
		run(t, s, "site", c("SET", fmt.Sprint("k", i), "v", "EX", fmt.Sprint(1+i%3)))
	}
	run(t, s, "site", c("SET", "keep", "v"))
	count := func() (n int) {
		_ = s.Records(func(r Record) bool {
			if r.Kind == 'm' {
				n++
			}
			return true
		})
		return
	}
	clk.ms += 1000 // the i%3 == 0 third is due
	if got := run(t, s, "site", c("GET", "k0"))[0].Val; got != nil {
		t.Fatalf("expired key readable: %v", got)
	}
	if n := count(); n != 2500 { // k0 deleted lazily
		t.Fatalf("after lazy delete: %d keys", n)
	}
	// 834 keys were due at +1s; k0 is already gone. Batches of 500.
	if n, err := s.Sweep(500); err != nil || n != 500 {
		t.Fatalf("sweep: %d %v", n, err)
	}
	if n, err := s.Sweep(500); err != nil || n != 333 {
		t.Fatalf("second sweep: %d %v", n, err)
	}
	clk.ms += 2000
	total := 0
	for {
		n, err := s.Sweep(1000)
		if err != nil {
			t.Fatal(err)
		}
		if total += n; n == 0 {
			break
		}
	}
	if total != 1666 || count() != 1 {
		t.Fatalf("swept %d, %d keys left", total, count())
	}
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
}

// The background sweeper runs on a real ticker.
func TestRunSweeper(t *testing.T) {
	s, clk := newTest(t)
	var mu sync.Mutex
	s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return clk.now() }
	run(t, s, "site", c("SET", "a", "1", "EX", "1"), c("HINCRBY", "b", "f", "1"), c("EXPIRE", "b", "1"))
	mu.Lock()
	clk.ms += 1000
	mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.RunSweeper(ctx, 5*time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for {
		empty := true
		_ = s.Records(func(r Record) bool { empty = r.Kind != 's' && r.Kind != 'h' && r.Kind != 'm'; return empty })
		if empty {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sweeper did not delete expired keys")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

// A tampered layout is reported, and the sweeper refuses to act on an index
// that disagrees with the metadata.
func TestLayoutTamper(t *testing.T) {
	s, clk := newTest(t)
	run(t, s, "site", c("SET", "a", "1", "EX", "10"), c("HINCRBY", "h", "f", "1"))
	db := s.DB()
	cases := []struct {
		name string
		fn   func(tx *vtdb.Tx) error
	}{
		{"index entry removed", func(tx *vtdb.Tx) error { _, err := tx.Delete(expiryKey(clk.ms+10_000, "a")); return err }},
		{"stray index entry", func(tx *vtdb.Tx) error { return tx.Put(expiryKey(clk.ms+5, "h"), nil) }},
		{"value without metadata", func(tx *vtdb.Tx) error { return tx.Put(stringKey("ghost"), encodeRecord(Stamp{"site", 1}, nil)) }},
		{"field under a string", func(tx *vtdb.Tx) error { return tx.Put(hashKey("a", "f"), encodeRecord(Stamp{"site", 1}, []byte("1"))) }},
		{"bad header", func(tx *vtdb.Tx) error { return tx.Put(stringKey("a"), []byte{9, 9}) }},
		{"bad source", func(tx *vtdb.Tx) error { return tx.Put(metaKey("h"), encodeMeta(Stamp{"NOPE", 1}, typeHash, 0)) }},
	}
	for _, tc := range cases {
		err := db.Update(func(tx *vtdb.Tx) error {
			if err := tc.fn(tx); err != nil {
				return err
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CheckLayout(); !errors.Is(err, ErrLayout) {
			t.Fatalf("%s: CheckLayout = %v", tc.name, err)
		}
		// Undo by restoring a clean state.
		_ = db.Update(func(tx *vtdb.Tx) error {
			var ks [][]byte
			_ = tx.Scan(nil, nil, func(k, _ []byte) bool { ks = append(ks, append([]byte{}, k...)); return true })
			for _, k := range ks {
				if _, err := tx.Delete(k); err != nil {
					return err
				}
			}
			return nil
		})
		run(t, s, "site", c("SET", "a", "1", "EX", "10"), c("HINCRBY", "h", "f", "1"))
		if err := s.CheckLayout(); err != nil {
			t.Fatalf("%s: clean state: %v", tc.name, err)
		}
	}
	// Sweeper vs. an index that points at the wrong time.
	_ = db.Update(func(tx *vtdb.Tx) error { return tx.Put(expiryKey(clk.ms+1, "h"), nil) })
	clk.ms += 2
	if _, err := s.Sweep(10); !errors.Is(err, ErrLayout) {
		t.Fatalf("sweep over a bad index: %v", err)
	}
}

// Concurrent pipelines and the sweeper, under -race. Counters must add up.
func TestConcurrentPipelines(t *testing.T) {
	s, _ := newTest(t)
	s.now = time.Now
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.RunSweeper(ctx, time.Millisecond)
	var wg sync.WaitGroup
	var reads atomic.Int64
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if _, err := s.Exec("site", [][]string{
					c("HINCRBY", "day", "n", "1"), c("INCR", "total"),
					c("SET", fmt.Sprint("tmp", w), "x", "PX", "1"), c("HGETALL", "day"),
				}); err != nil {
					t.Error(err)
					return
				}
				reads.Add(1)
			}
		}(w)
	}
	wg.Wait()
	got := run(t, s, "site", c("HGETALL", "day"), c("GET", "total"))
	if !reflect.DeepEqual(got, []Reply{{Val: []string{"n", "1600"}}, {Val: "1600"}}) {
		t.Fatalf("%#v", got)
	}
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB().Check(); err != nil {
		t.Fatal(err)
	}
}

// The largest key, field and value, written by the longest source id, fit
// in a tree node at every page size; one byte more is refused cleanly.
func TestLimitsAreTight(t *testing.T) {
	if l := LimitsFor(4096); l != (Limits{MaxKey: 502, MaxKeyField: 508, MaxValue: 2518}) {
		t.Fatalf("4 KB limits changed (update the README): %+v", l)
	}
	src := "s0123456789abcdef0123456789abcde" // 32 characters, the maximum
	if len(src) != maxSourceLen || !ValidSource(src) {
		t.Fatal(len(src))
	}
	for _, ps := range []int{256, 512, 4096, 65536} {
		c := &clock{ms: 1_700_000_000_000}
		db, s := openStore(t, filepath.Join(t.TempDir(), "l.vtdb"), ps, c)
		l := s.Limits()
		k := fmt.Sprintf("%0*d", l.MaxKey, 7)
		hk := fmt.Sprintf("%0*d", l.MaxKey, 8)
		f := fmt.Sprintf("%0*d", l.MaxKeyField-l.MaxKey, 9)
		v := fmt.Sprintf("%0*d", l.MaxValue, 7)
		got, err := s.Exec(src, [][]string{
			{"SET", k, v, "EX", "100"}, {"HINCRBY", hk, f, "1"}, {"EXPIRE", hk, "100"},
			{"SET", k + "x", "v"}, {"SET", "k", v + "x"}, {"HINCRBY", hk, f + "x", "1"}, {"INCR", k + "x"},
		})
		if err != nil {
			t.Fatalf("ps %d: %v", ps, err)
		}
		for i := 0; i < 3; i++ {
			if got[i].Err != "" {
				t.Fatalf("ps %d cmd %d: %s", ps, i, got[i].Err)
			}
		}
		for i := 3; i < 7; i++ {
			if got[i].Err == "" {
				t.Fatalf("ps %d cmd %d: over-limit write accepted", ps, i)
			}
		}
		if r, _ := s.Exec("site", [][]string{{"GET", k + "x"}, {"TTL", k + "x"}, {"DEL", k + "x"}}); r[0].Val != nil || r[1].Val != int64(-2) || r[2].Val != int64(0) {
			t.Fatalf("over-long key reads: %#v", r)
		}
		if err := s.CheckLayout(); err != nil {
			t.Fatal(err)
		}
		db.Close()
	}
}
