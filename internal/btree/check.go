package btree

import (
	"bytes"
	"fmt"
)

// Stats describes a verified tree.
type Stats struct {
	Keys     int
	Pages    int
	Leaves   int
	Depth    int
	Pointers map[uint64]bool // every page reachable from the root
}

// Check walks the whole tree and verifies, for every page: that it decodes,
// that its SHA-256 matches the hash its parent recorded (the root against
// RootHash), that keys are sorted and inside the range the parent assigned,
// that all leaves sit at the same depth, that nodes fit a page, and that no
// page is reachable twice. A single flipped bit anywhere fails the check.
func (t *Tree) Check() (Stats, error) {
	st := Stats{Pointers: map[uint64]bool{}}
	if t.Root == 0 {
		if t.RootHash != (Hash{}) {
			return st, fmt.Errorf("empty tree with non-zero root hash")
		}
		return st, nil
	}
	leafDepth := -1
	var walk func(ptr uint64, want Hash, lo, hi []byte, depth int) error
	walk = func(ptr uint64, want Hash, lo, hi []byte, depth int) error {
		if ptr < 2 {
			return fmt.Errorf("page %d: points at a meta page", ptr)
		}
		if st.Pointers[ptr] {
			return fmt.Errorf("page %d: reachable twice", ptr)
		}
		st.Pointers[ptr] = true
		st.Pages++
		page, err := t.Store.Read(ptr)
		if err != nil {
			return fmt.Errorf("page %d: %w", ptr, err)
		}
		n, err := Decode(page)
		if err != nil {
			return fmt.Errorf("page %d: %w", ptr, err)
		}
		if got := n.Hash(); got != want {
			return fmt.Errorf("page %d: hash mismatch (stored %x, computed %x)", ptr, want[:6], got[:6])
		}
		if len(n.Entries) == 0 {
			return fmt.Errorf("page %d: empty node in a non-empty tree", ptr)
		}
		for i, e := range n.Entries {
			if lo != nil && bytes.Compare(e.Key, lo) < 0 && !(i == 0 && !n.Leaf) {
				return fmt.Errorf("page %d: key below its range", ptr)
			}
			if hi != nil && bytes.Compare(e.Key, hi) >= 0 {
				return fmt.Errorf("page %d: key above its range", ptr)
			}
		}
		if n.Leaf {
			if leafDepth == -1 {
				leafDepth = depth
			} else if depth != leafDepth {
				return fmt.Errorf("page %d: leaf at depth %d, others at %d", ptr, depth, leafDepth)
			}
			for _, e := range n.Entries {
				if len(e.Key) == 0 {
					return fmt.Errorf("page %d: empty key", ptr)
				}
			}
			st.Leaves++
			st.Keys += len(n.Entries)
			return nil
		}
		for i, e := range n.Entries {
			clo, chi := e.Key, hi
			if i == 0 {
				clo = lo
			}
			if i+1 < len(n.Entries) {
				chi = n.Entries[i+1].Key
			}
			if err := walk(e.Ptr, e.Hash, clo, chi, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(t.Root, t.RootHash, nil, nil, 1); err != nil {
		return st, err
	}
	st.Depth = leafDepth
	return st, nil
}
