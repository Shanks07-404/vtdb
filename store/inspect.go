package store

import (
	"bytes"
	"encoding/binary"
	"fmt"

	"github.com/Shanks07-404/vtdb"
)

// Record is one decoded tree entry of the type layer.
type Record struct {
	Kind  byte   // 's' string, 'h' hash field, 'm' metadata, 'x' expiry index, 'c' commit log entry, 'q' quarantine record, 't' last commit time
	Key   string // Redis key
	Field string // hash field (Kind 'h')
	Value []byte // string value or hash field value (Kinds 's', 'h')
	Type  byte   // key type (Kind 'm')
	Exp   int64  // expiry, Unix ms, 0 = none (Kinds 'm', 'x')
	Stamp Stamp  // who wrote it and when (Kinds 's', 'h', 'm')
}

// TypeName returns "string" or "hash".
func TypeName(t byte) string {
	switch t {
	case typeString:
		return "string"
	case typeHash:
		return "hash"
	}
	return fmt.Sprintf("type(%d)", t)
}

func decodeEntry(k, v []byte) (Record, error) {
	bad := func(why string) (Record, error) {
		return Record{}, fmt.Errorf("%w: tree key %q: %s", ErrLayout, k, why)
	}
	switch {
	case bytes.HasPrefix(k, pfxString):
		st, p, err := decodeRecord(v)
		if err != nil {
			return bad(err.Error())
		}
		return Record{Kind: 's', Key: string(k[2:]), Value: p, Stamp: st}, nil
	case bytes.HasPrefix(k, pfxHash):
		if len(k) < 4 {
			return bad("short hash key")
		}
		n := int(binary.BigEndian.Uint16(k[2:]))
		if len(k) < 4+n {
			return bad("hash key length past end")
		}
		st, p, err := decodeRecord(v)
		if err != nil {
			return bad(err.Error())
		}
		return Record{Kind: 'h', Key: string(k[4 : 4+n]), Field: string(k[4+n:]), Value: p, Stamp: st}, nil
	case bytes.HasPrefix(k, pfxMeta):
		m, err := decodeMeta(v)
		if err != nil {
			return bad(err.Error())
		}
		return Record{Kind: 'm', Key: string(k[2:]), Type: m.typ, Exp: m.exp, Stamp: m.stamp}, nil
	case bytes.HasPrefix(k, pfxExpiry):
		at, key, ok := splitExpiryKey(k)
		if !ok || len(v) != 0 {
			return bad("malformed expiry index entry")
		}
		return Record{Kind: 'x', Key: key, Exp: at}, nil
	case bytes.HasPrefix(k, pfxCommit):
		if len(k) != len(pfxCommit)+12 {
			return bad("malformed commit log key")
		}
		return Record{Kind: 'c'}, nil
	case bytes.Equal(k, timeKey):
		if len(v) != 8 {
			return bad("malformed commit time")
		}
		return Record{Kind: 't'}, nil
	case bytes.HasPrefix(k, pfxQuarantine):
		if len(k) != len(pfxQuarantine)+10 {
			return bad("malformed quarantine key")
		}
		return Record{Kind: 'q'}, nil
	}
	return bad("unknown prefix")
}

// Records calls fn for every record in one snapshot, in tree order.
func (s *Store) Records(fn func(Record) bool) error {
	return s.db.View(func(tx *vtdb.Tx) error {
		var bad error
		err := tx.Scan(nil, nil, func(k, v []byte) bool {
			r, err := decodeEntry(k, v)
			if err != nil {
				bad = err
				return false
			}
			return fn(r)
		})
		if err != nil {
			return err
		}
		return bad
	})
}

// CheckLayout verifies the type layer in one snapshot: every record decodes
// and carries a valid source; every string and hash field has metadata of
// the right type; every key with metadata has its data; the expiry index
// and the metadata agree exactly.
func (s *Store) CheckLayout() error {
	meta := map[string]Record{}
	strs := map[string]bool{}
	fields := map[string]int{}
	index := map[string]int64{}
	err := s.Records(func(r Record) bool {
		switch r.Kind {
		case 'm':
			meta[r.Key] = r
		case 's':
			strs[r.Key] = true
		case 'h':
			fields[r.Key]++
		case 'x':
			if _, dup := index[r.Key]; dup {
				index[r.Key] = -1
			} else {
				index[r.Key] = r.Exp
			}
		}
		return true
	})
	if err != nil {
		return err
	}
	bad := func(f string, a ...any) error { return fmt.Errorf("%w: "+f, append([]any{ErrLayout}, a...)...) }
	for k, m := range meta {
		if !ValidSource(m.Stamp.Source) {
			return bad("metadata of %q has invalid source %q", k, m.Stamp.Source)
		}
		switch m.Type {
		case typeString:
			if !strs[k] || fields[k] > 0 {
				return bad("string %q: value present %v, hash fields %d", k, strs[k], fields[k])
			}
		case typeHash:
			if fields[k] == 0 || strs[k] {
				return bad("hash %q: %d fields, string value present %v", k, fields[k], strs[k])
			}
		}
		if at, ok := index[k]; ok != (m.Exp != 0) || at != m.Exp {
			return bad("%q: metadata expiry %d, index %d (present %v)", k, m.Exp, at, ok)
		}
	}
	for k := range strs {
		if _, ok := meta[k]; !ok {
			return bad("string %q has no metadata", k)
		}
	}
	for k := range fields {
		if _, ok := meta[k]; !ok {
			return bad("hash %q has no metadata", k)
		}
	}
	for k := range index {
		if _, ok := meta[k]; !ok {
			return bad("expiry index entry for %q has no metadata", k)
		}
	}
	return nil
}
