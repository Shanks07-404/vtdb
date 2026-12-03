package btree

import (
	"bytes"
	"testing"
)

// Decode must never panic, and anything it accepts must re-encode to the
// exact same bytes (the encoding is canonical).
func FuzzDecode(f *testing.F) {
	leaf := (&Node{Leaf: true, Entries: []Entry{{Key: []byte("a"), Val: []byte("1")}, {Key: []byte("bb"), Val: []byte("22")}}}).Encode(256)
	inner := (&Node{Entries: []Entry{{Key: []byte("a"), Ptr: 7}, {Key: []byte("m"), Ptr: 9}}}).Encode(256)
	f.Add(leaf)
	f.Add(inner)
	f.Add([]byte{2, 1, 0, 0})
	f.Fuzz(func(t *testing.T, page []byte) {
		n, err := Decode(page)
		if err != nil {
			return
		}
		if n.Size() > len(page) {
			t.Fatalf("decoded node (%d bytes) larger than its page (%d)", n.Size(), len(page))
		}
		if again := n.Encode(len(page)); !bytes.Equal(again, page) {
			t.Fatal("accepted a non-canonical page")
		}
	})
}

// FuzzVerifyProof mutates real proofs (bytes, keys, hashes, values, node
// order, leaf flags, splices from other proofs) as the input directs. The
// verifier must never panic, and anything it accepts must be the true answer
// for the key it was asked about.
func FuzzVerifyProof(f *testing.F) {
	tr, model := buildTree(f, 256, 400, 11)
	keys := probeKeys(400)
	f.Add(uint16(3), uint16(5), []byte{})
	f.Add(uint16(10), uint16(10), []byte{0, 0, 0, 1, 2})
	f.Add(uint16(7), uint16(9), []byte{3, 1, 1, 4, 0, 9, 5, 2, 2})
	f.Fuzz(func(t *testing.T, proveFor, askFor uint16, muts []byte) {
		a, b := keys[int(proveFor)%len(keys)], keys[int(askFor)%len(keys)]
		p, err := tr.Prove(a)
		if err != nil {
			t.Fatal(err)
		}
		next := func() int {
			if len(muts) == 0 {
				return 0
			}
			v := int(muts[0])
			muts = muts[1:]
			return v
		}
		for len(muts) > 0 && len(p.Nodes) > 0 {
			n := p.Nodes[next()%len(p.Nodes)]
			e := &n.Entries[next()%len(n.Entries)]
			switch next() % 8 {
			case 0:
				if len(e.Key) > 0 {
					e.Key[next()%len(e.Key)] ^= byte(next() | 1)
				}
			case 1:
				e.Hash[next()%HashSize] ^= byte(next() | 1)
			case 2:
				e.Val = append(e.Val, byte(next()))
			case 3:
				e.Key = append(bytes.Clone(e.Key), byte(next()))
			case 4:
				n.Leaf = !n.Leaf
			case 5:
				i, j := next()%len(p.Nodes), next()%len(p.Nodes)
				p.Nodes[i], p.Nodes[j] = p.Nodes[j], p.Nodes[i]
			case 6:
				other, _ := tr.Prove(keys[next()%len(keys)])
				d := next() % len(p.Nodes)
				if d < len(other.Nodes) {
					p.Nodes = append(p.Nodes[:d:d], other.Nodes[d:]...)
				}
			case 7:
				if len(n.Entries) > 1 {
					k := next() % len(n.Entries)
					n.Entries = append(n.Entries[:k:k], n.Entries[k+1:]...)
				}
			}
		}
		v, ok, err := VerifyProof(tr.RootHash, b, p)
		if err != nil {
			return
		}
		want, has := model[string(b)]
		if ok != has || !bytes.Equal(v, want) {
			t.Fatalf("accepted a wrong answer for %q: %x %v (truth %x %v)", b, v, ok, want, has)
		}
	})
}
