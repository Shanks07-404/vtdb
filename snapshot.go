package vtdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

// Retained snapshots keep an old commit readable (and provable) after newer
// commits have replaced it.
//
//   - Persisted snapshots are stored in the tree itself under reserved keys
//     (prefix 0x00), so the list is crash-consistent and covered by the root
//     hash. Pages reachable from them are never reused, and every retained
//     tree is hash-verified at open, like the current one.
//   - The last Options.KeepRecent commits are also kept, in memory only: their
//     pages aren't reused while they are recent. They don't survive a restart.

// Snapshot is a commit that can still be read.
type Snapshot struct {
	Txid      uint64
	RootHash  btree.Hash
	Time      time.Time // a moment at which this commit was the current state
	Persisted bool
	root      uint64
}

var (
	// ErrReservedKey is returned for user keys starting with 0x00, which the
	// engine keeps for its own records.
	ErrReservedKey = errors.New("vtdb: keys starting with 0x00 are reserved")
	// ErrNoSnapshot is returned by ViewAt for a commit that isn't retained.
	ErrNoSnapshot = errors.New("vtdb: commit is not retained")
)

var snapPrefix = []byte("\x00snap")

func reserved(key []byte) bool { return len(key) > 0 && key[0] == 0 }

func snapKey(txid uint64) []byte { return binary.BigEndian.AppendUint64(bytes.Clone(snapPrefix), txid) }

func encodeSnap(root uint64, h btree.Hash, at time.Time) []byte {
	b := binary.BigEndian.AppendUint64(nil, root)
	b = append(b, h[:]...)
	return binary.BigEndian.AppendUint64(b, uint64(at.UnixMilli()))
}

func decodeSnap(k, v []byte) (Snapshot, error) {
	if len(k) != len(snapPrefix)+8 || len(v) != 8+btree.HashSize+8 {
		return Snapshot{}, fmt.Errorf("%w: malformed snapshot record", ErrCorrupt)
	}
	s := Snapshot{Txid: binary.BigEndian.Uint64(k[len(snapPrefix):]), root: binary.BigEndian.Uint64(v), Persisted: true}
	copy(s.RootHash[:], v[8:])
	s.Time = time.UnixMilli(int64(binary.BigEndian.Uint64(v[8+btree.HashSize:])))
	if (s.root == 0) != (s.RootHash == btree.Hash{}) {
		return Snapshot{}, fmt.Errorf("%w: snapshot %d: root and hash disagree", ErrCorrupt, s.Txid)
	}
	return s, nil
}

// listSnapshots reads the persisted snapshot records of a tree.
func listSnapshots(t *btree.Tree) ([]Snapshot, error) {
	var out []Snapshot
	var bad error
	err := t.Scan(snapPrefix, btree.PrefixEnd(snapPrefix), func(k, v []byte) bool {
		s, err := decodeSnap(k, v)
		if err != nil {
			bad = err
			return false
		}
		out = append(out, s)
		return true
	})
	if err == nil {
		err = bad
	}
	return out, err
}

// pinnedPages walks (and fully verifies) every snapshot tree and returns the
// set of pages they use.
func (db *DB) pinnedPages(list []Snapshot, npages uint64) (map[uint64]bool, error) {
	pinned := map[uint64]bool{}
	for _, s := range list {
		if s.root == 0 {
			continue
		}
		if s.root < 2 || s.root >= npages {
			return nil, fmt.Errorf("%w: snapshot %d: root page %d out of range", ErrCorrupt, s.Txid, s.root)
		}
		st, err := (&btree.Tree{Root: s.root, RootHash: s.RootHash, Store: &readStore{db}}).Check()
		if err != nil {
			return nil, fmt.Errorf("%w: snapshot %d: %v", ErrCorrupt, s.Txid, err)
		}
		for p := range st.Pointers {
			if p < 2 || p >= npages {
				return nil, fmt.Errorf("%w: snapshot %d: page %d out of range", ErrCorrupt, s.Txid, p)
			}
			pinned[p] = true
		}
	}
	return pinned, nil
}

// RetainBase persists the commit this write transaction started from, so it
// stays readable with ViewAt after later commits. at should be a moment at
// which that commit was still the current state (e.g. now).
func (tx *Tx) RetainBase(at time.Time) error {
	if err := tx.writeCheck(); err != nil {
		return err
	}
	tx.snapsChanged = true
	return tx.tree.Put(snapKey(tx.meta.txid), encodeSnap(tx.meta.root, tx.meta.rootHash, at))
}

// Release stops retaining a persisted snapshot. Its pages become reusable
// once no open reader uses them.
func (tx *Tx) Release(txid uint64) (bool, error) {
	if err := tx.writeCheck(); err != nil {
		return false, err
	}
	tx.snapsChanged = true
	return tx.tree.Delete(snapKey(txid))
}

// Snapshots lists the persisted snapshots as this transaction sees them.
func (tx *Tx) Snapshots() ([]Snapshot, error) {
	if tx.done {
		return nil, ErrTxDone
	}
	return listSnapshots(tx.tree)
}

func (tx *Tx) writeCheck() error {
	if tx.done {
		return ErrTxDone
	}
	if !tx.writable {
		return ErrReadOnly
	}
	return nil
}

// Snapshots returns the retained commits, oldest first: persisted ones and
// the recent in-memory ones.
func (db *DB) Snapshots() []Snapshot {
	db.mu.Lock()
	defer db.mu.Unlock()
	out := append([]Snapshot{}, db.snaps...)
	seen := map[uint64]bool{}
	for _, s := range out {
		seen[s.Txid] = true
	}
	for _, s := range db.recent {
		if !seen[s.Txid] {
			out = append(out, s)
		}
	}
	sortSnaps(out)
	return out
}

func sortSnaps(s []Snapshot) { sort.Slice(s, func(i, j int) bool { return s[i].Txid < s[j].Txid }) }

// ViewAt runs fn in a read transaction on a retained commit (or the current
// one). It returns ErrNoSnapshot if the commit isn't retained.
func (db *DB) ViewAt(txid uint64, fn func(tx *Tx) error) error {
	tx, err := db.beginReadAt(txid)
	if err != nil {
		return err
	}
	defer tx.endRead()
	return fn(tx)
}

func (db *DB) beginReadAt(txid uint64) (*Tx, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil, ErrClosed
	}
	m := db.meta
	if txid != m.txid {
		found := false
		for _, list := range [][]Snapshot{db.snaps, db.recent} {
			for _, s := range list {
				if s.Txid == txid {
					m = meta{pageSize: db.ps, txid: s.Txid, root: s.root, rootHash: s.RootHash}
					found = true
				}
			}
		}
		if !found {
			return nil, fmt.Errorf("%w: %d", ErrNoSnapshot, txid)
		}
	}
	tx := &Tx{db: db, meta: m}
	db.readers[m.txid]++
	tx.tree = &btree.Tree{Root: m.root, RootHash: m.rootHash, Store: &readStore{db}}
	return tx, nil
}

// setSnapshots installs a new persisted list after a commit changed it.
// Pages no longer pinned go back through pending at the current commit, so
// readers still using an old snapshot keep them until they finish.
// Called with db.mu held.
func (db *DB) setSnapshots(list []Snapshot, pinned map[uint64]bool) {
	db.snaps, db.pinned = list, pinned
	keep := db.held[:0]
	var back []uint64
	for _, p := range db.held {
		if pinned[p] {
			keep = append(keep, p)
		} else {
			back = append(back, p)
		}
	}
	db.held = keep
	if len(back) > 0 {
		db.pending = append(db.pending, pendingFree{txid: db.meta.txid, pages: back})
	}
}
