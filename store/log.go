package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/btree"
)

// The commit log records, inside each commit, every change it made to a
// string, hash field or metadata record:
//
//	c|<txid u64 BE><seq u32 BE = 0>   header: [record header: source, time][previous root hash]
//	c|<txid u64 BE><seq u32 BE = i>   change i: see encodeChange
//
// The expiry index (x|) is derived from metadata and isn't logged. The log
// lives in the same tree as the data, so it is covered by the same root hash
// and committed atomically with the changes it describes. It is what
// revert-by-source works from: who changed which record, what it was before,
// and by how much each counter moved.

// SourceExpiry is the source of commits made by the expiry sweeper.
const SourceExpiry = "system:expiry"

var pfxCommit = []byte("c|")

// Change kinds and causes.
const (
	ChangePut    byte = 'p'
	ChangeDelete byte = 'd'

	CauseWrite  byte = 'w' // done by the commit's source
	CauseExpiry byte = 'e' // an expired key being deleted (lazily or by the sweeper)
)

const (
	flagPrev       = 1 << 0 // a previous value existed
	flagPrevHashed = 1 << 1 // only its SHA-256 is stored (it didn't fit)
	flagDelta      = 1 << 2 // a counter increment
)

// Change is one logged change to one tree record.
type Change struct {
	Kind, Cause byte
	TreeKey     []byte
	Rec         Record // the record's identity (Kind 's', 'h' or 'm', Key, Field)
	HasPrev     bool
	Prev        []byte     // previous stored value (with its own stamp), if HasPrev and it fit
	PrevHash    btree.Hash // SHA-256 of the previous stored value, if HasPrev
	NewHash     btree.Hash // SHA-256 of the new stored value (puts)
	HasDelta    bool
	Delta       int64
}

// PrevStamp decodes who wrote the previous value, if it was stored inline.
func (c Change) PrevStamp() (Stamp, bool) {
	if !c.HasPrev || c.Prev == nil {
		return Stamp{}, false
	}
	st, _, err := decodeRecord(c.Prev)
	return st, err == nil
}

// Commit is one logged commit.
type Commit struct {
	Txid     uint64
	Stamp    Stamp
	PrevRoot btree.Hash
	Changes  []Change
}

func commitKey(txid uint64, seq uint32) []byte {
	k := binary.BigEndian.AppendUint64(bytes.Clone(pfxCommit), txid)
	return binary.BigEndian.AppendUint32(k, seq)
}

// encodeChange: [kind][cause][flags][len(key) u16][key][delta i64 if flagDelta]
// [new hash 32 if put][prev hash 32 if flagPrev][len(prev) u16][prev] (prev
// inline only if flagPrev and not flagPrevHashed).
func encodeChange(c *Change, maxValue int) []byte {
	build := func(inline bool) []byte {
		var flags byte
		if c.HasPrev {
			flags |= flagPrev
			if !inline {
				flags |= flagPrevHashed
			}
		}
		if c.HasDelta {
			flags |= flagDelta
		}
		b := []byte{c.Kind, c.Cause, flags}
		b = binary.BigEndian.AppendUint16(b, uint16(len(c.TreeKey)))
		b = append(b, c.TreeKey...)
		if c.HasDelta {
			b = binary.BigEndian.AppendUint64(b, uint64(c.Delta))
		}
		if c.Kind == ChangePut {
			b = append(b, c.NewHash[:]...)
		}
		if c.HasPrev {
			b = append(b, c.PrevHash[:]...)
			if inline {
				b = binary.BigEndian.AppendUint16(b, uint16(len(c.Prev)))
				b = append(b, c.Prev...)
			}
		}
		return b
	}
	if b := build(true); len(b) <= maxValue {
		return b
	}
	return build(false)
}

func decodeChange(v []byte) (Change, error) {
	var c Change
	bad := func(why string) (Change, error) { return Change{}, fmt.Errorf("%w: log change: %s", ErrLayout, why) }
	if len(v) < 5 {
		return bad("short")
	}
	c.Kind, c.Cause = v[0], v[1]
	flags := v[2]
	if (c.Kind != ChangePut && c.Kind != ChangeDelete) || (c.Cause != CauseWrite && c.Cause != CauseExpiry) || flags&^7 != 0 {
		return bad("bad kind, cause or flags")
	}
	n := int(binary.BigEndian.Uint16(v[3:]))
	v = v[5:]
	if len(v) < n {
		return bad("key past end")
	}
	c.TreeKey, v = bytes.Clone(v[:n]), v[n:]
	take := func(k int) ([]byte, bool) {
		if len(v) < k {
			return nil, false
		}
		out := v[:k]
		v = v[k:]
		return out, true
	}
	if flags&flagDelta != 0 {
		b, ok := take(8)
		if !ok {
			return bad("short delta")
		}
		c.HasDelta, c.Delta = true, int64(binary.BigEndian.Uint64(b))
	}
	if c.Kind == ChangePut {
		b, ok := take(32)
		if !ok {
			return bad("short new hash")
		}
		copy(c.NewHash[:], b)
	}
	if flags&flagPrev != 0 {
		c.HasPrev = true
		b, ok := take(32)
		if !ok {
			return bad("short previous hash")
		}
		copy(c.PrevHash[:], b)
		if flags&flagPrevHashed == 0 {
			l, ok := take(2)
			if !ok {
				return bad("short previous length")
			}
			p, ok := take(int(binary.BigEndian.Uint16(l)))
			if !ok {
				return bad("previous value past end")
			}
			c.Prev = bytes.Clone(p)
			if sha256.Sum256(c.Prev) != c.PrevHash {
				return bad("previous value doesn't match its hash")
			}
		}
	} else if flags&flagPrevHashed != 0 {
		return bad("hashed flag without a previous value")
	}
	if len(v) != 0 {
		return bad("trailing bytes")
	}
	rec, ok := identity(c.TreeKey)
	if !ok {
		return bad("change to an unlogged record kind")
	}
	c.Rec = rec
	return c, nil
}

// identity returns kind, key and field of a logged tree key.
func identity(k []byte) (Record, bool) {
	switch {
	case bytes.HasPrefix(k, pfxString):
		return Record{Kind: 's', Key: string(k[2:])}, true
	case bytes.HasPrefix(k, pfxMeta):
		return Record{Kind: 'm', Key: string(k[2:])}, true
	case bytes.HasPrefix(k, pfxHash) && len(k) >= 4:
		n := int(binary.BigEndian.Uint16(k[2:]))
		if len(k) >= 4+n {
			return Record{Kind: 'h', Key: string(k[4 : 4+n]), Field: string(k[4+n:])}, true
		}
	}
	return Record{}, false
}

// ---- writing, from inside a pipeline's transaction ----

// put stores a logged record. delta is set for counter increments.
func (o *op) put(k, v []byte, cause byte, delta *int64) error {
	prev, had, err := o.tx.Get(k)
	if err != nil {
		return err
	}
	c := Change{Kind: ChangePut, Cause: cause, TreeKey: bytes.Clone(k), NewHash: sha256.Sum256(v)}
	if had {
		c.HasPrev, c.Prev, c.PrevHash = true, prev, sha256.Sum256(prev)
	}
	if delta != nil {
		c.HasDelta, c.Delta = true, *delta
	}
	o.changes = append(o.changes, c)
	return o.tx.Put(k, v)
}

// del deletes a logged record if it exists.
func (o *op) del(k []byte, cause byte) error {
	prev, had, err := o.tx.Get(k)
	if err != nil || !had {
		return err
	}
	o.changes = append(o.changes, Change{Kind: ChangeDelete, Cause: cause, TreeKey: bytes.Clone(k), HasPrev: true, Prev: prev, PrevHash: sha256.Sum256(prev)})
	_, err = o.tx.Delete(k)
	return err
}

// flushLog writes the commit's log records, if it changed anything.
func (o *op) flushLog(source string) error {
	if len(o.changes) == 0 {
		return nil
	}
	txid := o.tx.Txid() + 1
	head := encodeRecord(Stamp{Source: source, Time: o.now}, o.base[:])
	if err := o.tx.Put(commitKey(txid, 0), head); err != nil {
		return err
	}
	for i := range o.changes {
		if err := o.tx.Put(commitKey(txid, uint32(i+1)), encodeChange(&o.changes[i], o.maxValue)); err != nil {
			return err
		}
	}
	return nil
}

// ---- reading ----

// Commits returns logged commits with txid >= since, oldest first, at most
// limit of them (0 = no limit), optionally only those by source.
func (s *Store) Commits(since uint64, source string, limit int) ([]Commit, error) {
	var out []Commit
	err := s.db.View(func(tx *vtdb.Tx) error {
		var err error
		out, err = readCommits(tx, since, source, limit)
		return err
	})
	return out, err
}

func readCommits(tx *vtdb.Tx, since uint64, source string, limit int) ([]Commit, error) {
	var out []Commit
	var cur *Commit
	var bad error
	skip := false
	err := tx.Scan(commitKey(since, 0), btree.PrefixEnd(pfxCommit), func(k, v []byte) bool {
		if len(k) != len(pfxCommit)+12 {
			bad = fmt.Errorf("%w: malformed log key %q", ErrLayout, k)
			return false
		}
		txid := binary.BigEndian.Uint64(k[2:])
		seq := binary.BigEndian.Uint32(k[10:])
		if seq == 0 {
			if cur != nil && !skip {
				out = append(out, *cur)
			}
			if limit > 0 && len(out) >= limit {
				cur = nil
				return false
			}
			st, p, err := decodeRecord(v)
			if err != nil || len(p) != btree.HashSize {
				bad = fmt.Errorf("%w: log header %d", ErrLayout, txid)
				return false
			}
			cur = &Commit{Txid: txid, Stamp: st}
			copy(cur.PrevRoot[:], p)
			skip = source != "" && st.Source != source
			return true
		}
		if cur == nil || cur.Txid != txid || int(seq) != len(cur.Changes)+1 {
			bad = fmt.Errorf("%w: log change %d/%d out of sequence", ErrLayout, txid, seq)
			return false
		}
		c, err := decodeChange(v)
		if err != nil {
			bad = err
			return false
		}
		cur.Changes = append(cur.Changes, c)
		return true
	})
	if err == nil {
		err = bad
	}
	if err != nil {
		return nil, err
	}
	if cur != nil && !skip && (limit == 0 || len(out) < limit) {
		out = append(out, *cur)
	}
	return out, nil
}

// CheckLog replays the whole commit log from an empty database and checks
// that it explains the current data exactly: every change's previous value
// matches what the log says was there, and the end state's records (strings,
// hash fields, metadata) are exactly the ones stored, with the same bytes.
// A write that bypassed the log, a missing commit or an edited log entry
// all fail it.
func (s *Store) CheckLog() error {
	return s.db.View(func(tx *vtdb.Tx) error {
		commits, err := readCommits(tx, 0, "", 0)
		if err != nil {
			return err
		}
		state := map[string]btree.Hash{}
		var prevTxid uint64
		for _, c := range commits {
			if c.Txid <= prevTxid {
				return fmt.Errorf("%w: log commits out of order at %d", ErrLayout, c.Txid)
			}
			prevTxid = c.Txid
			if len(c.Changes) == 0 {
				return fmt.Errorf("%w: commit %d logged no changes", ErrLayout, c.Txid)
			}
			for i, ch := range c.Changes {
				k := string(ch.TreeKey)
				cur, has := state[k]
				if has != ch.HasPrev || (has && cur != ch.PrevHash) {
					return fmt.Errorf("%w: commit %d change %d (%q): log says previous=%v, replay has %v", ErrLayout, c.Txid, i+1, k, ch.HasPrev, has)
				}
				if ch.Kind == ChangePut {
					state[k] = ch.NewHash
				} else {
					delete(state, k)
				}
			}
		}
		seen := 0
		var bad error
		err = tx.Scan(nil, nil, func(k, v []byte) bool {
			if !(bytes.HasPrefix(k, pfxString) || bytes.HasPrefix(k, pfxHash) || bytes.HasPrefix(k, pfxMeta)) {
				return true
			}
			seen++
			if h, ok := state[string(k)]; !ok || h != sha256.Sum256(v) {
				bad = fmt.Errorf("%w: record %q doesn't match the log (logged %v)", ErrLayout, k, ok)
				return false
			}
			return true
		})
		if err == nil {
			err = bad
		}
		if err == nil && seen != len(state) {
			err = fmt.Errorf("%w: log replay has %d records, database has %d", ErrLayout, len(state), seen)
		}
		return err
	})
}
