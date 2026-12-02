package btree

import (
	"bytes"
	"errors"
	"fmt"
)

// A Proof shows what a lookup of one key returns in the tree committed to by
// a root hash: the nodes on the path from the root to the leaf the lookup
// reaches, without page ids. Because each internal node carries its
// children's hashes and the verifier re-does the lookup's routing, the same
// proof shows presence (the key is in that leaf, with this value) or
// absence (the key would be in that leaf, and isn't).
type Proof struct {
	Nodes []*Node // root first, leaf last; empty for an empty tree
}

// MaxProofDepth bounds the path a verifier will accept.
const MaxProofDepth = 32

// ErrBadProof is returned for every proof that doesn't verify.
var ErrBadProof = errors.New("btree: proof does not verify")

// Prove builds the proof for key against this tree.
func (t *Tree) Prove(key []byte) (*Proof, error) {
	p := &Proof{}
	if t.Root == 0 {
		return p, nil
	}
	ptr := t.Root
	for depth := 0; ; depth++ {
		if depth == MaxProofDepth {
			return nil, fmt.Errorf("%w: tree deeper than %d", ErrCorrupt, MaxProofDepth)
		}
		n, err := t.node(ptr)
		if err != nil {
			return nil, err
		}
		c := &Node{Leaf: n.Leaf, Entries: make([]Entry, len(n.Entries))}
		for i, e := range n.Entries {
			c.Entries[i] = Entry{Key: bytes.Clone(e.Key), Val: bytes.Clone(e.Val), Hash: e.Hash}
		}
		p.Nodes = append(p.Nodes, c)
		if n.Leaf {
			return p, nil
		}
		ptr = n.Entries[childIndex(n, key)].Ptr
	}
}

// VerifyProof checks p against root and returns what a lookup of key gives
// in that tree: its value and true, or nil and false if it is absent.
//
// It recomputes every node hash from the leaf up and checks that each one
// matches the hash its parent (or root) records, that the path is exactly
// the one a lookup of key takes, and that every node is well formed (keys
// strictly increasing and inside the range its parent assigns). So a
// verified absence means the key is not anywhere in the tree.
func VerifyProof(root Hash, key []byte, p *Proof) ([]byte, bool, error) {
	bad := func(f string, a ...any) ([]byte, bool, error) {
		return nil, false, fmt.Errorf("%w: "+f, append([]any{ErrBadProof}, a...)...)
	}
	if p == nil {
		return bad("no proof")
	}
	if root == (Hash{}) {
		if len(p.Nodes) != 0 {
			return bad("empty tree with a non-empty path")
		}
		return nil, false, nil
	}
	if len(p.Nodes) == 0 || len(p.Nodes) > MaxProofDepth {
		return bad("path of %d nodes", len(p.Nodes))
	}
	want := root
	var lo, hi []byte
	for d, n := range p.Nodes {
		if n == nil || len(n.Entries) == 0 || len(n.Entries) > 0xffff {
			return bad("node %d is empty or oversized", d)
		}
		if last := d == len(p.Nodes)-1; n.Leaf != last {
			return bad("node %d: leaf=%v at depth %d of %d", d, n.Leaf, d, len(p.Nodes))
		}
		if n.Hash() != want {
			return bad("node %d: hash mismatch", d)
		}
		for i, e := range n.Entries {
			if (n.Leaf && (e.Hash != Hash{} || e.Ptr != 0)) || (!n.Leaf && (len(e.Val) != 0 || e.Ptr != 0)) {
				return bad("node %d: non-canonical entry", d)
			}
			if i > 0 && bytes.Compare(n.Entries[i-1].Key, e.Key) >= 0 {
				return bad("node %d: keys out of order", d)
			}
			if lo != nil && bytes.Compare(e.Key, lo) < 0 && !(i == 0 && !n.Leaf) {
				return bad("node %d: key below its range", d)
			}
			if hi != nil && bytes.Compare(e.Key, hi) >= 0 {
				return bad("node %d: key above its range", d)
			}
		}
		if n.Leaf {
			if i, ok := leafIndex(n, key); ok {
				return bytes.Clone(n.Entries[i].Val), true, nil
			}
			return nil, false, nil
		}
		i := childIndex(n, key)
		if i > 0 {
			lo = n.Entries[i].Key
		}
		if i+1 < len(n.Entries) {
			hi = n.Entries[i+1].Key
		}
		want = n.Entries[i].Hash
	}
	return bad("path ends without a leaf")
}
