package btree

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
)

// Store gives the tree its pages. Pages handed out by Read must not be
// modified. Write stores a new page and returns its id; Free tells the store a
// page is no longer referenced by the tree being built (the store decides when
// it can safely be reused).
type Store interface {
	PageSize() int
	Read(ptr uint64) ([]byte, error)
	Write(page []byte) (uint64, error)
	Free(ptr uint64)
}

var (
	ErrEmptyKey      = errors.New("btree: empty key")
	ErrKeyTooLarge   = errors.New("btree: key too large")
	ErrValueTooLarge = errors.New("btree: value too large")
)

// Limits derived from the page size. Any single leaf entry and any internal
// node with two entries always fit in one page, so splits always terminate.
func MaxKey(pageSize int) int   { return pageSize / 8 }
func MaxValue(pageSize int) int { return pageSize*3/4 - MaxKey(pageSize) }

// Tree is a copy-on-write B+tree. Root == 0 means the tree is empty.
// Every change writes new pages for the path from the leaf to the root and
// frees the old ones, so earlier roots stay valid until the store reuses them.
type Tree struct {
	Root     uint64
	RootHash Hash
	Store    Store
}

func (t *Tree) node(ptr uint64) (*Node, error) {
	page, err := t.Store.Read(ptr)
	if err != nil {
		return nil, err
	}
	n, err := Decode(page)
	if err != nil {
		return nil, fmt.Errorf("page %d: %w", ptr, err)
	}
	return n, nil
}

func (t *Tree) write(n *Node) (Entry, error) {
	page := n.Encode(t.Store.PageSize())
	ptr, err := t.Store.Write(page)
	if err != nil {
		return Entry{}, err
	}
	return Entry{Key: n.Entries[0].Key, Ptr: ptr, Hash: n.Hash()}, nil
}

// childIndex picks the child of an internal node that covers key: the last
// entry whose key is <= key. The first entry covers everything below the
// second, so lookups never fall off the left edge.
func childIndex(n *Node, key []byte) int {
	i := sort.Search(len(n.Entries), func(i int) bool { return bytes.Compare(n.Entries[i].Key, key) > 0 })
	if i == 0 {
		return 0
	}
	return i - 1
}

// leafIndex returns the position of key in a leaf and whether it is present.
func leafIndex(n *Node, key []byte) (int, bool) {
	i := sort.Search(len(n.Entries), func(i int) bool { return bytes.Compare(n.Entries[i].Key, key) >= 0 })
	return i, i < len(n.Entries) && bytes.Equal(n.Entries[i].Key, key)
}

func (t *Tree) check(key, val []byte) error {
	ps := t.Store.PageSize()
	switch {
	case len(key) == 0:
		return ErrEmptyKey
	case len(key) > MaxKey(ps):
		return fmt.Errorf("%w: %d > %d bytes", ErrKeyTooLarge, len(key), MaxKey(ps))
	case len(val) > MaxValue(ps):
		return fmt.Errorf("%w: %d > %d bytes", ErrValueTooLarge, len(val), MaxValue(ps))
	}
	return nil
}

// Get returns the value for key.
func (t *Tree) Get(key []byte) ([]byte, bool, error) {
	if t.Root == 0 {
		return nil, false, nil
	}
	ptr := t.Root
	for {
		n, err := t.node(ptr)
		if err != nil {
			return nil, false, err
		}
		if n.Leaf {
			i, ok := leafIndex(n, key)
			if !ok {
				return nil, false, nil
			}
			return n.Entries[i].Val, true, nil
		}
		ptr = n.Entries[childIndex(n, key)].Ptr
	}
}

// Put inserts or replaces key.
func (t *Tree) Put(key, val []byte) error {
	if err := t.check(key, val); err != nil {
		return err
	}
	key, val = bytes.Clone(key), bytes.Clone(val)
	if t.Root == 0 {
		e, err := t.write(&Node{Leaf: true, Entries: []Entry{{Key: key, Val: val}}})
		if err != nil {
			return err
		}
		t.Root, t.RootHash = e.Ptr, e.Hash
		return nil
	}
	parts, err := t.insert(t.Root, key, val)
	if err != nil {
		return err
	}
	return t.setRoot(parts)
}

// setRoot writes the new top level; if it split, a new root is added above.
func (t *Tree) setRoot(parts []*Node) error {
	for {
		entries := make([]Entry, 0, len(parts))
		for _, p := range parts {
			e, err := t.write(p)
			if err != nil {
				return err
			}
			entries = append(entries, e)
		}
		if len(entries) == 1 {
			t.Root, t.RootHash = entries[0].Ptr, entries[0].Hash
			return nil
		}
		parts = t.split(&Node{Entries: entries})
	}
}

// insert returns the replacement for the subtree at ptr: one node, or several
// if it had to split. Nodes are returned unwritten so the caller can write them.
func (t *Tree) insert(ptr uint64, key, val []byte) ([]*Node, error) {
	n, err := t.node(ptr)
	if err != nil {
		return nil, err
	}
	t.Store.Free(ptr)
	out := &Node{Leaf: n.Leaf}
	if n.Leaf {
		i, found := leafIndex(n, key)
		out.Entries = make([]Entry, 0, len(n.Entries)+1)
		out.Entries = append(out.Entries, n.Entries[:i]...)
		out.Entries = append(out.Entries, Entry{Key: key, Val: val})
		if found {
			i++
		}
		out.Entries = append(out.Entries, n.Entries[i:]...)
		return t.split(out), nil
	}
	i := childIndex(n, key)
	kids, err := t.insert(n.Entries[i].Ptr, key, val)
	if err != nil {
		return nil, err
	}
	written := make([]Entry, 0, len(kids))
	for _, k := range kids {
		e, err := t.write(k)
		if err != nil {
			return nil, err
		}
		written = append(written, e)
	}
	out.Entries = make([]Entry, 0, len(n.Entries)+len(written)-1)
	out.Entries = append(out.Entries, n.Entries[:i]...)
	out.Entries = append(out.Entries, written...)
	out.Entries = append(out.Entries, n.Entries[i+1:]...)
	return t.split(out), nil
}

// split divides a node that is too big for a page into two (or, with very
// large entries, three) nodes, keeping the two-way split as even as possible.
func (t *Tree) split(n *Node) []*Node {
	ps := t.Store.PageSize()
	if n.Size() <= ps {
		return []*Node{n}
	}
	sizes := make([]int, len(n.Entries))
	total := 0
	for i := range n.Entries {
		sizes[i] = entrySize(n.Leaf, &n.Entries[i])
		total += sizes[i]
	}
	best, bestMax := -1, 0
	left := 0
	for i := 1; i < len(n.Entries); i++ {
		left += sizes[i-1]
		l, r := headerSize+left, headerSize+total-left
		if l <= ps && r <= ps {
			if m := max(l, r); best < 0 || m < bestMax {
				best, bestMax = i, m
			}
		}
	}
	if best > 0 {
		return []*Node{
			{Leaf: n.Leaf, Entries: n.Entries[:best]},
			{Leaf: n.Leaf, Entries: n.Entries[best:]},
		}
	}
	// No even two-way split fits: take the largest prefix that fits, split the rest.
	used, i := headerSize, 0
	for i < len(n.Entries) && used+sizes[i] <= ps {
		used += sizes[i]
		i++
	}
	if i == 0 {
		panic("btree: single entry larger than a page")
	}
	return append([]*Node{{Leaf: n.Leaf, Entries: n.Entries[:i]}}, t.split(&Node{Leaf: n.Leaf, Entries: n.Entries[i:]})...)
}

// Delete removes key and reports whether it was present.
func (t *Tree) Delete(key []byte) (bool, error) {
	if t.Root == 0 || len(key) == 0 {
		return false, nil
	}
	n, found, err := t.remove(t.Root, key)
	if err != nil || !found {
		return found, err
	}
	if n == nil {
		t.Root, t.RootHash = 0, Hash{}
		return true, nil
	}
	// An internal root with a single child is replaced by that child.
	for !n.Leaf && len(n.Entries) == 1 {
		e := n.Entries[0]
		child, err := t.node(e.Ptr)
		if err != nil {
			return true, err
		}
		if child.Leaf || len(child.Entries) != 1 {
			t.Root, t.RootHash = e.Ptr, e.Hash
			return true, nil
		}
		t.Store.Free(e.Ptr)
		n = child
	}
	return true, t.setRoot(t.split(n))
}

// remove returns the new version of the subtree at ptr (nil if it became
// empty). If the key isn't there, nothing is freed or written.
func (t *Tree) remove(ptr uint64, key []byte) (*Node, bool, error) {
	n, err := t.node(ptr)
	if err != nil {
		return nil, false, err
	}
	if n.Leaf {
		i, found := leafIndex(n, key)
		if !found {
			return nil, false, nil
		}
		t.Store.Free(ptr)
		out := &Node{Leaf: true, Entries: append(append([]Entry{}, n.Entries[:i]...), n.Entries[i+1:]...)}
		if len(out.Entries) == 0 {
			return nil, true, nil
		}
		return out, true, nil
	}
	i := childIndex(n, key)
	kid, found, err := t.remove(n.Entries[i].Ptr, key)
	if err != nil || !found {
		return nil, found, err
	}
	t.Store.Free(ptr)
	entries := append([]Entry{}, n.Entries...)
	switch {
	case kid == nil:
		entries = append(entries[:i], entries[i+1:]...)
	case kid.Size() > t.Store.PageSize():
		// The child's first key changed to a longer one somewhere below, so
		// an internal node grew past a page: split it, as insert does.
		parts := t.split(kid)
		repl := make([]Entry, 0, len(parts))
		for _, p := range parts {
			e, err := t.write(p)
			if err != nil {
				return nil, true, err
			}
			repl = append(repl, e)
		}
		entries = append(entries[:i], append(repl, entries[i+1:]...)...)
	default:
		// Merge an underfull child with a neighbour when both fit in one page.
		ps := t.Store.PageSize()
		merged := false
		if kid.Size() < ps/4 {
			for _, j := range []int{i - 1, i + 1} {
				if j < 0 || j >= len(entries) {
					continue
				}
				sib, err := t.node(entries[j].Ptr)
				if err != nil {
					return nil, true, err
				}
				var m *Node
				if j < i {
					m = &Node{Leaf: kid.Leaf, Entries: append(append([]Entry{}, sib.Entries...), kid.Entries...)}
				} else {
					m = &Node{Leaf: kid.Leaf, Entries: append(append([]Entry{}, kid.Entries...), sib.Entries...)}
				}
				if m.Size() > ps {
					continue
				}
				t.Store.Free(entries[j].Ptr)
				e, err := t.write(m)
				if err != nil {
					return nil, true, err
				}
				lo := min(i, j)
				entries = append(append(entries[:lo], e), entries[lo+2:]...)
				merged = true
				break
			}
		}
		if !merged {
			e, err := t.write(kid)
			if err != nil {
				return nil, true, err
			}
			entries[i] = e
		}
	}
	if len(entries) == 0 {
		return nil, true, nil
	}
	return &Node{Entries: entries}, true, nil
}
