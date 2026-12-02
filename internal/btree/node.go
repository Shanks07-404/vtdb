// Package btree implements a copy-on-write B+tree whose internal nodes carry
// the SHA-256 hash of each child page. Every page is immutable once written,
// so the hash of the root page commits to the entire tree (a Merkle tree).
package btree

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

// Page layout (all integers little-endian):
//
//	offset 0  type    uint8   1 = internal, 2 = leaf
//	offset 1  version uint8   format version (1)
//	offset 2  nkeys   uint16
//	internal nodes only, per entry: child page id uint64 + child hash [32]byte
//	per entry: end offset of its key/value record, uint16, relative to the record area
//	record area, per entry: klen uint16, vlen uint16, key, value
//
// Unused bytes up to the page size are zero, so a page's hash is the hash of
// all of its bytes.
const (
	typeInternal = 1
	typeLeaf     = 2
	version      = 1
	headerSize   = 4
	ptrSize      = 8
	HashSize     = sha256.Size
	offSize      = 2
	recHeader    = 4
)

// Hash is the SHA-256 of one page.
type Hash = [HashSize]byte

// Entry is one key in a node. Leaves use Key and Val; internal nodes use Key
// (the first key of the child), Ptr and Hash.
type Entry struct {
	Key  []byte
	Val  []byte
	Ptr  uint64
	Hash Hash
}

// Node is a decoded page.
type Node struct {
	Leaf    bool
	Entries []Entry
}

var ErrCorrupt = errors.New("btree: corrupt page")

func entrySize(leaf bool, e *Entry) int {
	n := offSize + recHeader + len(e.Key)
	if leaf {
		return n + len(e.Val)
	}
	return n + ptrSize + HashSize
}

// Size is the number of bytes the node needs when encoded.
func (n *Node) Size() int {
	s := headerSize
	for i := range n.Entries {
		s += entrySize(n.Leaf, &n.Entries[i])
	}
	return s
}

// Encode serializes the node into a zero-padded page of pageSize bytes.
// The caller must make sure Size() <= pageSize.
func (n *Node) Encode(pageSize int) []byte {
	if n.Size() > pageSize {
		panic(fmt.Sprintf("btree: node of %d bytes does not fit a %d-byte page", n.Size(), pageSize))
	}
	page := make([]byte, pageSize)
	if n.Leaf {
		page[0] = typeLeaf
	} else {
		page[0] = typeInternal
	}
	page[1] = version
	binary.LittleEndian.PutUint16(page[2:], uint16(len(n.Entries)))
	pos := headerSize
	if !n.Leaf {
		for _, e := range n.Entries {
			binary.LittleEndian.PutUint64(page[pos:], e.Ptr)
			copy(page[pos+ptrSize:], e.Hash[:])
			pos += ptrSize + HashSize
		}
	}
	offs := pos
	recs := offs + offSize*len(n.Entries)
	end := 0
	for i, e := range n.Entries {
		r := recs + end
		binary.LittleEndian.PutUint16(page[r:], uint16(len(e.Key)))
		vlen := 0
		if n.Leaf {
			vlen = len(e.Val)
		}
		binary.LittleEndian.PutUint16(page[r+2:], uint16(vlen))
		copy(page[r+recHeader:], e.Key)
		if n.Leaf {
			copy(page[r+recHeader+len(e.Key):], e.Val)
		}
		end += recHeader + len(e.Key) + vlen
		binary.LittleEndian.PutUint16(page[offs+offSize*i:], uint16(end))
	}
	return page
}

// Decode parses a page. It never panics on malformed input: every length is
// bounds-checked, keys must be strictly increasing, and an internal node must
// have at least one child. Returned slices alias the page.
func Decode(page []byte) (*Node, error) {
	if len(page) < headerSize {
		return nil, fmt.Errorf("%w: short page", ErrCorrupt)
	}
	var leaf bool
	switch page[0] {
	case typeLeaf:
		leaf = true
	case typeInternal:
	default:
		return nil, fmt.Errorf("%w: unknown node type %d", ErrCorrupt, page[0])
	}
	if page[1] != version {
		return nil, fmt.Errorf("%w: unknown format version %d", ErrCorrupt, page[1])
	}
	n := int(binary.LittleEndian.Uint16(page[2:]))
	if !leaf && n == 0 {
		return nil, fmt.Errorf("%w: empty internal node", ErrCorrupt)
	}
	pos := headerSize
	per := offSize
	if !leaf {
		per += ptrSize + HashSize
	}
	if pos+per*n > len(page) {
		return nil, fmt.Errorf("%w: %d entries do not fit", ErrCorrupt, n)
	}
	node := &Node{Leaf: leaf, Entries: make([]Entry, n)}
	if !leaf {
		for i := 0; i < n; i++ {
			node.Entries[i].Ptr = binary.LittleEndian.Uint64(page[pos:])
			copy(node.Entries[i].Hash[:], page[pos+ptrSize:pos+ptrSize+HashSize])
			pos += ptrSize + HashSize
		}
	}
	offs := pos
	recs := offs + offSize*n
	start := 0
	for i := 0; i < n; i++ {
		end := int(binary.LittleEndian.Uint16(page[offs+offSize*i:]))
		r := recs + start
		if end < start+recHeader || recs+end > len(page) {
			return nil, fmt.Errorf("%w: bad record offset", ErrCorrupt)
		}
		klen := int(binary.LittleEndian.Uint16(page[r:]))
		vlen := int(binary.LittleEndian.Uint16(page[r+2:]))
		if recHeader+klen+vlen != end-start || (!leaf && vlen != 0) {
			return nil, fmt.Errorf("%w: bad record length", ErrCorrupt)
		}
		node.Entries[i].Key = page[r+recHeader : r+recHeader+klen]
		if leaf {
			node.Entries[i].Val = page[r+recHeader+klen : r+recHeader+klen+vlen]
		}
		if i > 0 && bytes.Compare(node.Entries[i-1].Key, node.Entries[i].Key) >= 0 {
			return nil, fmt.Errorf("%w: keys out of order", ErrCorrupt)
		}
		start = end
	}
	// Canonical encoding: everything after the last record must be zero, so no
	// byte of a page can change without being noticed.
	for _, c := range page[recs+start:] {
		if c != 0 {
			return nil, fmt.Errorf("%w: non-zero padding", ErrCorrupt)
		}
	}
	return node, nil
}

// Hash is the node's Merkle hash. It covers the node type and every key,
// value and child hash, but not child page ids: the hash depends on the data
// and the tree's shape, not on where pages happen to sit in the file. Page ids
// are still protected: a wrong id leads to a page whose hash doesn't match.
func (n *Node) Hash() Hash {
	h := sha256.New()
	var buf [8]byte
	if n.Leaf {
		buf[0] = typeLeaf
	} else {
		buf[0] = typeInternal
	}
	binary.LittleEndian.PutUint32(buf[1:5], uint32(len(n.Entries)))
	h.Write(buf[:5])
	for i := range n.Entries {
		e := &n.Entries[i]
		binary.LittleEndian.PutUint32(buf[:4], uint32(len(e.Key)))
		h.Write(buf[:4])
		h.Write(e.Key)
		if n.Leaf {
			binary.LittleEndian.PutUint32(buf[:4], uint32(len(e.Val)))
			h.Write(buf[:4])
			h.Write(e.Val)
		} else {
			h.Write(e.Hash[:])
		}
	}
	var out Hash
	h.Sum(out[:0])
	return out
}
