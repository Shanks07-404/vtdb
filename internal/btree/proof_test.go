package btree

import (
	"bytes"
	"fmt"
	"math/rand"
	"testing"
)

func buildTree(t testing.TB, ps, n int, seed int64) (*Tree, map[string][]byte) {
	t.Helper()
	r := rand.New(rand.NewSource(seed))
	tr := &Tree{Store: newMem(ps)}
	model := map[string][]byte{}
	for i := 0; i < n; i++ {
		k := []byte(fmt.Sprintf("k%05d", r.Intn(n*2)))
		v := make([]byte, r.Intn(20))
		r.Read(v)
		if err := tr.Put(k, v); err != nil {
			t.Fatal(err)
		}
		model[string(k)] = v
	}
	for i := 0; i < n/4; i++ {
		k := []byte(fmt.Sprintf("k%05d", r.Intn(n*2)))
		if _, err := tr.Delete(k); err != nil {
			t.Fatal(err)
		}
		delete(model, string(k))
	}
	return tr, model
}

func probeKeys(n int) [][]byte {
	ks := [][]byte{[]byte("a"), []byte("k"), []byte("k0"), []byte("z"), {0}, {0xff, 0xff}}
	for i := 0; i < n*2+2; i++ {
		ks = append(ks, []byte(fmt.Sprintf("k%05d", i)), []byte(fmt.Sprintf("k%05d!", i)))
	}
	return ks
}

// Every key, present or absent, gets a proof that verifies to the truth.
func TestProofsPresenceAndAbsence(t *testing.T) {
	for _, ps := range []int{256, 4096} {
		tr, model := buildTree(t, ps, 1500, int64(ps))
		st, err := tr.Check()
		if err != nil {
			t.Fatal(err)
		}
		if ps == 256 && st.Depth < 3 {
			t.Fatalf("tree too shallow for a useful test: depth %d", st.Depth)
		}
		for _, k := range probeKeys(1500) {
			p, err := tr.Prove(k)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.Nodes) != st.Depth {
				t.Fatalf("path of %d nodes, depth %d", len(p.Nodes), st.Depth)
			}
			v, ok, err := VerifyProof(tr.RootHash, k, p)
			want, has := model[string(k)]
			if err != nil || ok != has || !bytes.Equal(v, want) {
				t.Fatalf("ps %d key %q: got %x %v %v, want %x %v", ps, k, v, ok, err, want, has)
			}
		}
	}
	// Empty tree: everything is absent, with an empty path.
	empty := &Tree{Store: newMem(256)}
	p, _ := empty.Prove([]byte("x"))
	if _, ok, err := VerifyProof(Hash{}, []byte("x"), p); ok || err != nil || len(p.Nodes) != 0 {
		t.Fatal("empty tree proof")
	}
}

// A proof never verifies a wrong answer: any change to any byte on the path
// is caught, a proof for one key can't be passed off for another (unless the
// lookup really takes the same path, in which case it gives the true answer),
// and a proof doesn't verify against another root.
func TestProofTampering(t *testing.T) {
	tr, model := buildTree(t, 256, 800, 3)
	keys := probeKeys(800)
	k := []byte("k00010")
	if _, ok := model[string(k)]; !ok {
		model[string(k)] = []byte("v")
		if err := tr.Put(k, []byte("v")); err != nil {
			t.Fatal(err)
		}
	}
	p, _ := tr.Prove(k)
	flips := 0
	for d, n := range p.Nodes {
		for i := range n.Entries {
			fields := [][]byte{n.Entries[i].Key, n.Entries[i].Val, n.Entries[i].Hash[:]}
			for _, f := range fields {
				for b := range f {
					f[b] ^= 0x01
					if _, _, err := VerifyProof(tr.RootHash, k, p); err == nil {
						t.Fatalf("flip in node %d entry %d accepted", d, i)
					}
					f[b] ^= 0x01
					flips++
				}
			}
		}
		n.Leaf = !n.Leaf
		if _, _, err := VerifyProof(tr.RootHash, k, p); err == nil {
			t.Fatalf("leaf flag flip in node %d accepted", d)
		}
		n.Leaf = !n.Leaf
	}
	if _, _, err := VerifyProof(tr.RootHash, k, p); err != nil {
		t.Fatal("proof broken by the test itself")
	}
	t.Logf("%d single-bit flips, all rejected", flips)
	// Dropping, repeating or truncating nodes.
	for _, bad := range []*Proof{{p.Nodes[1:]}, {p.Nodes[:len(p.Nodes)-1]}, {append([]*Node{p.Nodes[0]}, p.Nodes...)}, {}, nil} {
		if _, _, err := VerifyProof(tr.RootHash, k, bad); err == nil {
			t.Fatal("malformed path accepted")
		}
	}
	// Wrong root.
	other := tr.RootHash
	other[0] ^= 1
	if _, _, err := VerifyProof(other, k, p); err == nil {
		t.Fatal("proof verified against a different root")
	}
	// Proofs swapped between keys.
	for _, a := range keys[:200] {
		pa, _ := tr.Prove(a)
		for _, b := range keys[:200] {
			v, ok, err := VerifyProof(tr.RootHash, b, pa)
			if err != nil {
				continue
			}
			want, has := model[string(b)]
			if ok != has || !bytes.Equal(v, want) {
				t.Fatalf("proof for %q verified a wrong answer for %q", a, b)
			}
		}
	}
}
