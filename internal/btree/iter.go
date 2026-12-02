package btree

import "bytes"

// Scan calls fn for every key in [start, end) in order (nil end = no upper
// bound; nil start = from the first key). It stops early if fn returns false.
// The slices passed to fn are only valid during the call.
func (t *Tree) Scan(start, end []byte, fn func(key, val []byte) bool) error {
	if t.Root == 0 {
		return nil
	}
	_, err := t.scan(t.Root, start, end, fn)
	return err
}

func (t *Tree) scan(ptr uint64, start, end []byte, fn func(key, val []byte) bool) (bool, error) {
	n, err := t.node(ptr)
	if err != nil {
		return false, err
	}
	if n.Leaf {
		i := 0
		if start != nil {
			i, _ = leafIndex(n, start)
		}
		for ; i < len(n.Entries); i++ {
			e := n.Entries[i]
			if end != nil && bytes.Compare(e.Key, end) >= 0 {
				return false, nil
			}
			if !fn(e.Key, e.Val) {
				return false, nil
			}
		}
		return true, nil
	}
	i := 0
	if start != nil {
		i = childIndex(n, start)
	}
	for ; i < len(n.Entries); i++ {
		if end != nil && i > 0 && bytes.Compare(n.Entries[i].Key, end) >= 0 {
			return false, nil
		}
		more, err := t.scan(n.Entries[i].Ptr, start, end, fn)
		if err != nil || !more {
			return false, err
		}
	}
	return true, nil
}

// PrefixEnd returns the smallest key greater than every key with this prefix,
// or nil if there is none (prefix is all 0xff).
func PrefixEnd(prefix []byte) []byte {
	end := bytes.Clone(prefix)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return end[:i+1]
		}
	}
	return nil
}
