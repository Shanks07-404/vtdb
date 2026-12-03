package store

import (
	"errors"
	"fmt"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/btree"
)

// KeyProof proves what the database held for one Redis key, and optionally
// one hash field, at one commit: a Merkle proof for the key's metadata and
// one for its value (the string, or the hash field).
type KeyProof struct {
	Txid     uint64
	RootHash btree.Hash
	Time     time.Time // a moment at which this commit was the current state
	Key      string
	Field    *string // nil: prove the key (its string value, if it is a string)
	Meta     *btree.Proof
	Value    *btree.Proof
}

// KeyFacts is what a verified KeyProof establishes.
type KeyFacts struct {
	Exists   bool   // the key has metadata (it may have expired; see Expires)
	Type     string // "string" or "hash"
	Expires  time.Time
	MetaBy   Stamp // who last set the key's type/expiry, and when
	HasValue bool  // the string value, or the hash field, is present
	Value    string
	ValueBy  Stamp // who wrote the value, and when
}

// ExpiredAt reports whether the key had expired at t (it may still be on
// disk until it is next touched or swept).
func (f KeyFacts) ExpiredAt(t time.Time) bool { return !f.Expires.IsZero() && !t.Before(f.Expires) }

// ErrBadKeyProof is returned for key proofs that don't verify.
var ErrBadKeyProof = errors.New("store: key proof does not verify")

// Prove builds a KeyProof at commit txid (0 = the current commit). Past
// commits must be retained (see vtdb.DB.Snapshots).
func (s *Store) Prove(txid uint64, key string, field *string) (*KeyProof, error) {
	kp := &KeyProof{Key: key, Field: field}
	fill := func(tx *vtdb.Tx) error {
		kp.Txid, kp.RootHash = tx.Txid(), tx.RootHash()
		var err error
		if kp.Meta, err = tx.Prove(metaKey(key)); err != nil {
			return err
		}
		kp.Value, err = tx.Prove(valueKey(key, field))
		return err
	}
	if txid == 0 {
		kp.Time = s.now()
		if err := s.db.View(fill); err != nil {
			return nil, err
		}
		return kp, nil
	}
	for _, sn := range s.db.Snapshots() {
		if sn.Txid == txid {
			kp.Time = sn.Time
		}
	}
	if err := s.db.ViewAt(txid, fill); err != nil {
		return nil, err
	}
	if kp.Time.IsZero() { // the current commit, asked for by number
		kp.Time = s.now()
	}
	return kp, nil
}

func valueKey(key string, field *string) []byte {
	if field == nil {
		return stringKey(key)
	}
	return hashKey(key, *field)
}

// VerifyKeyProof checks both Merkle proofs against kp.RootHash and that they
// agree with each other (a string key has its value; a missing key has no
// value; a hash field exists only under a hash), and decodes the records,
// including who wrote each one.
func VerifyKeyProof(kp *KeyProof) (KeyFacts, error) {
	var f KeyFacts
	bad := func(format string, a ...any) (KeyFacts, error) {
		return KeyFacts{}, fmt.Errorf("%w: "+format, append([]any{ErrBadKeyProof}, a...)...)
	}
	if kp == nil {
		return bad("no proof")
	}
	mv, hasMeta, err := btree.VerifyProof(kp.RootHash, metaKey(kp.Key), kp.Meta)
	if err != nil {
		return bad("metadata: %v", err)
	}
	vv, hasVal, err := btree.VerifyProof(kp.RootHash, valueKey(kp.Key, kp.Field), kp.Value)
	if err != nil {
		return bad("value: %v", err)
	}
	if hasMeta {
		m, err := decodeMeta(mv)
		if err != nil {
			return bad("metadata record: %v", err)
		}
		f.Exists, f.Type, f.MetaBy = true, TypeName(m.typ), m.stamp
		if m.exp != 0 {
			f.Expires = time.UnixMilli(m.exp)
		}
		wantType := typeString
		if kp.Field != nil {
			wantType = typeHash
		}
		switch {
		case m.typ != wantType && hasVal:
			return bad("value present under a key of type %s", f.Type)
		case m.typ == typeString && kp.Field == nil && !hasVal:
			return bad("string key without a value")
		}
	} else if hasVal {
		return bad("value present without metadata")
	}
	if hasVal {
		st, p, err := decodeRecord(vv)
		if err != nil {
			return bad("value record: %v", err)
		}
		f.HasValue, f.Value, f.ValueBy = true, string(p), st
	}
	return f, nil
}
