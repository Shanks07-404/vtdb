package btree

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

// memStore keeps pages in memory and frees them immediately (no readers).
type memStore struct {
	ps    int
	pages map[uint64][]byte
	next  uint64
	freed map[uint64]bool
}

func newMem(ps int) *memStore {
	return &memStore{ps: ps, pages: map[uint64][]byte{}, next: 2, freed: map[uint64]bool{}}
}

func (m *memStore) PageSize() int { return m.ps }
func (m *memStore) Read(p uint64) ([]byte, error) {
	b, ok := m.pages[p]
	if !ok || m.freed[p] {
		return nil, fmt.Errorf("read of missing page %d", p)
	}
	return b, nil
}
func (m *memStore) Write(b []byte) (uint64, error) {
	if len(b) != m.ps {
		return 0, fmt.Errorf("page of %d bytes", len(b))
	}
	p := m.next
	m.next++
	m.pages[p] = b
	return p, nil
}
func (m *memStore) Free(p uint64) {
	if m.freed[p] {
		panic(fmt.Sprintf("double free of page %d", p))
	}
	m.freed[p] = true
}
func (m *memStore) live() int { return len(m.pages) - len(m.freed) }

func TestNodeRoundTrip(t *testing.T) {
	for _, leaf := range []bool{true, false} {
		n := &Node{Leaf: leaf}
		for i := 0; i < 20; i++ {
			e := Entry{Key: []byte(fmt.Sprintf("key-%03d", i))}
			if leaf {
				e.Val = bytes.Repeat([]byte{byte(i)}, i)
			} else {
				e.Ptr = uint64(100 + i)
				e.Hash[0], e.Hash[31] = byte(i), byte(255-i)
			}
			n.Entries = append(n.Entries, e)
		}
		page := n.Encode(4096)
		got, err := Decode(page)
		if err != nil {
			t.Fatal(err)
		}
		if got.Leaf != leaf || len(got.Entries) != 20 || got.Size() != n.Size() {
			t.Fatalf("round trip mismatch: leaf=%v n=%d", got.Leaf, len(got.Entries))
		}
		for i := range n.Entries {
			a, b := n.Entries[i], got.Entries[i]
			if !bytes.Equal(a.Key, b.Key) || !bytes.Equal(a.Val, b.Val) || a.Ptr != b.Ptr || a.Hash != b.Hash {
				t.Fatalf("entry %d differs", i)
			}
		}
	}
}

func TestDecodeRejectsCorruption(t *testing.T) {
	n := &Node{Leaf: true, Entries: []Entry{{Key: []byte("a"), Val: []byte("1")}, {Key: []byte("b"), Val: []byte("2")}}}
	page := n.Encode(256)
	bad := map[string]func([]byte){
		"type":      func(p []byte) { p[0] = 9 },
		"version":   func(p []byte) { p[1] = 7 },
		"count":     func(p []byte) { p[2] = 0xff },
		"order":     func(p []byte) { i := bytes.Index(p, []byte("b2")); p[i] = 'a' },
		"klen":      func(p []byte) { p[headerSize+2*offSize] = 200 },
		"truncated": nil,
		"padding":   func(p []byte) { p[len(p)-1] = 1 },
	}
	for name, f := range bad {
		p := bytes.Clone(page)
		if f == nil {
			p = p[:3]
		} else {
			f(p)
		}
		if _, err := Decode(p); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: want ErrCorrupt, got %v", name, err)
		}
	}
}

func randKey(r *rand.Rand, space int) []byte { return []byte(fmt.Sprintf("k%06d", r.Intn(space))) }

// TestModel applies random operations to the tree and to a map, and checks
// after every batch that they agree, that every hash verifies, and that no
// pages leak (live pages == pages reachable from the root).
func TestModel(t *testing.T) {
	for _, ps := range []int{256, 512, 4096} {
		t.Run(fmt.Sprintf("page%d", ps), func(t *testing.T) {
			r := rand.New(rand.NewSource(int64(ps)))
			st := newMem(ps)
			tr := &Tree{Store: st}
			model := map[string][]byte{}
			maxVal := min(MaxValue(ps), 200)
			for step := 0; step < 6000; step++ {
				k := randKey(r, 1500)
				switch op := r.Intn(10); {
				case op < 6:
					v := make([]byte, r.Intn(maxVal+1))
					r.Read(v)
					if err := tr.Put(k, v); err != nil {
						t.Fatal(err)
					}
					model[string(k)] = v
				case op < 9:
					found, err := tr.Delete(k)
					if err != nil {
						t.Fatal(err)
					}
					if _, ok := model[string(k)]; ok != found {
						t.Fatalf("step %d: delete %s found=%v, model=%v", step, k, found, ok)
					}
					delete(model, string(k))
				default:
					v, ok, err := tr.Get(k)
					if err != nil {
						t.Fatal(err)
					}
					mv, mok := model[string(k)]
					if ok != mok || !bytes.Equal(v, mv) {
						t.Fatalf("step %d: get %s mismatch", step, k)
					}
				}
				if step%500 == 499 {
					verify(t, tr, st, model)
				}
			}
			// Drain everything: the tree must end empty with no live pages.
			for k := range model {
				if ok, err := tr.Delete([]byte(k)); err != nil || !ok {
					t.Fatalf("drain %s: %v %v", k, ok, err)
				}
			}
			if tr.Root != 0 || st.live() != 0 {
				t.Fatalf("after draining: root=%d live pages=%d", tr.Root, st.live())
			}
		})
	}
}

func verify(t *testing.T, tr *Tree, st *memStore, model map[string][]byte) {
	t.Helper()
	stats, err := tr.Check()
	if err != nil {
		t.Fatal(err)
	}
	if stats.Keys != len(model) {
		t.Fatalf("tree has %d keys, model %d", stats.Keys, len(model))
	}
	if stats.Pages != st.live() {
		t.Fatalf("%d pages reachable but %d live: leak or double use", stats.Pages, st.live())
	}
	keys := make([]string, 0, len(model))
	for k := range model {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	i := 0
	err = tr.Scan(nil, nil, func(k, v []byte) bool {
		if i >= len(keys) || string(k) != keys[i] || !bytes.Equal(v, model[keys[i]]) {
			t.Fatalf("scan mismatch at %d: %s", i, k)
		}
		i++
		return true
	})
	if err != nil || i != len(keys) {
		t.Fatalf("scan saw %d of %d keys (%v)", i, len(keys), err)
	}
}

func TestScanRanges(t *testing.T) {
	st := newMem(256)
	tr := &Tree{Store: st}
	for i := 0; i < 500; i++ {
		if err := tr.Put([]byte(fmt.Sprintf("u%04d", i)), []byte{byte(i)}); err != nil {
			t.Fatal(err)
		}
	}
	collect := func(start, end []byte, limit int) []string {
		var out []string
		_ = tr.Scan(start, end, func(k, _ []byte) bool { out = append(out, string(k)); return len(out) < limit })
		return out
	}
	if got := collect([]byte("u0100"), []byte("u0105"), 100); fmt.Sprint(got) != "[u0100 u0101 u0102 u0103 u0104]" {
		t.Fatalf("range: %v", got)
	}
	if got := collect([]byte("u01005"), nil, 2); fmt.Sprint(got) != "[u0101 u0102]" {
		t.Fatalf("seek between keys: %v", got)
	}
	if got := collect([]byte("u0499"), nil, 100); len(got) != 1 {
		t.Fatalf("tail: %v", got)
	}
	if got := collect([]byte("v"), nil, 100); len(got) != 0 {
		t.Fatalf("past end: %v", got)
	}
	if got := collect([]byte("u02"), PrefixEnd([]byte("u02")), 1000); len(got) != 100 || got[0] != "u0200" || got[99] != "u0299" {
		t.Fatalf("prefix: %d keys", len(got))
	}
}

func TestLimitsAndBigEntries(t *testing.T) {
	ps := 512
	tr := &Tree{Store: newMem(ps)}
	if err := tr.Put(nil, []byte("x")); !errors.Is(err, ErrEmptyKey) {
		t.Fatal("empty key accepted")
	}
	if err := tr.Put(bytes.Repeat([]byte("k"), MaxKey(ps)+1), nil); !errors.Is(err, ErrKeyTooLarge) {
		t.Fatal("oversized key accepted")
	}
	if err := tr.Put([]byte("k"), make([]byte, MaxValue(ps)+1)); !errors.Is(err, ErrValueTooLarge) {
		t.Fatal("oversized value accepted")
	}
	// Max-size keys and values together force three-way splits.
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 300; i++ {
		k := bytes.Repeat([]byte{byte('a' + i%26)}, MaxKey(ps))
		copy(k, fmt.Sprintf("%05d", r.Intn(1000)))
		if err := tr.Put(k, make([]byte, MaxValue(ps))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tr.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestRootHashCommitsToContent(t *testing.T) {
	a, b := &Tree{Store: newMem(256)}, &Tree{Store: newMem(256)}
	for i := 0; i < 200; i++ {
		k := []byte(fmt.Sprintf("h%03d", i))
		_ = a.Put(k, []byte("v"))
		_ = b.Put(k, []byte("v"))
	}
	if a.RootHash != b.RootHash {
		t.Fatal("same operations, different root hash")
	}
	_ = b.Put([]byte("h100"), []byte("w"))
	if a.RootHash == b.RootHash {
		t.Fatal("changing one value did not change the root hash")
	}
	_ = b.Put([]byte("h100"), []byte("v"))
	if a.RootHash != b.RootHash {
		t.Fatal("restoring the value did not restore the root hash (hash must not depend on page ids)")
	}
}

func TestCheckCatchesTampering(t *testing.T) {
	st := newMem(256)
	tr := &Tree{Store: st}
	for i := 0; i < 300; i++ {
		_ = tr.Put([]byte(fmt.Sprintf("t%04d", i)), []byte("value"))
	}
	if _, err := tr.Check(); err != nil {
		t.Fatal(err)
	}
	// Flip one bit in every live page in turn: Check must fail each time.
	for p, b := range st.pages {
		if st.freed[p] {
			continue
		}
		for _, off := range []int{0, 10, len(b) - 1} {
			orig := b[off]
			b[off] ^= 0x01
			if _, err := tr.Check(); err == nil {
				t.Fatalf("flipping byte %d of page %d went unnoticed", off, p)
			}
			b[off] = orig
		}
	}
}

func TestEveryByteIsProtected(t *testing.T) {
	st := newMem(256)
	tr := &Tree{Store: st}
	for i := 0; i < 300; i++ {
		_ = tr.Put([]byte(fmt.Sprintf("t%04d", i)), []byte("value"))
	}
	root, _ := Decode(st.pages[tr.Root])
	if root.Leaf {
		t.Fatal("want a multi-level tree")
	}
	leaf := root.Entries[0].Ptr
	for _, p := range []uint64{tr.Root, leaf} {
		b := st.pages[p]
		for off := range b {
			for _, bit := range []byte{0x01, 0x80} {
				b[off] ^= bit
				if _, err := tr.Check(); err == nil {
					t.Fatalf("page %d byte %d bit %#x: change not detected", p, off, bit)
				}
				b[off] ^= bit
			}
		}
	}
}

// Regression (found by the week-4 store model test): an internal entry's key
// is its child's first key, so deleting a child's first key can replace a
// separator with a longer one and grow the parent past a page. Random keys of
// every length up to the limit, with many deletes, exercise that path.
func TestModelVariableKeyLengths(t *testing.T) {
	for _, ps := range []int{256, 512} {
		for seed := int64(1); seed <= 4; seed++ {
			r := rand.New(rand.NewSource(seed))
			tr := &Tree{Store: newMem(ps)}
			model := map[string][]byte{}
			var keys [][]byte
			for step := 0; step < 4000; step++ {
				if r.Intn(5) < 3 || len(keys) == 0 {
					k := make([]byte, 1+r.Intn(MaxKey(ps)))
					for i := range k {
						k[i] = byte('a' + r.Intn(3))
					}
					v := make([]byte, r.Intn(MaxValue(ps)+1))
					if err := tr.Put(k, v); err != nil {
						t.Fatal(err)
					}
					if _, ok := model[string(k)]; !ok {
						keys = append(keys, k)
					}
					model[string(k)] = v
				} else {
					i := r.Intn(len(keys))
					k := keys[i]
					keys[i] = keys[len(keys)-1]
					keys = keys[:len(keys)-1]
					if found, err := tr.Delete(k); err != nil || !found {
						t.Fatalf("delete: %v %v", found, err)
					}
					delete(model, string(k))
				}
			}
			st, err := tr.Check()
			if err != nil || st.Keys != len(model) {
				t.Fatalf("ps %d seed %d: %v, %d keys vs %d", ps, seed, err, st.Keys, len(model))
			}
		}
	}
}
