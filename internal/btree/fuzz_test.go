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
