package store

import (
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Physical layout on the ordered key space of the B+tree. Every Redis key K
// becomes one or more tree keys:
//
//	s|K                    string value
//	h|<len(K) u16 BE>K F   one hash field F (HGETALL = one prefix scan)
//	m|K                    metadata: type and expiry
//	x|<expiry ms u64 BE>K  expiry index, ordered by time (the sweeper walks it)
//
// The hash key length prefix makes the encoding prefix-free: no two
// different (K, F) pairs can produce the same tree key, and the prefix scan
// for K never picks up fields of a longer key that starts with K.
//
// Every value stored under s|, h| and m| starts with a header recording who
// wrote it and when: [version 1B][len(source) 1B][source][commit time ms u64 BE].
// The x| index carries no value: it is derived from m| and checked against it.

const (
	recVersion = 1

	typeString byte = 1
	typeHash   byte = 2

	maxSourceLen = 32
	maxHeader    = 1 + 1 + maxSourceLen + 8
)

var (
	pfxString = []byte("s|")
	pfxHash   = []byte("h|")
	pfxMeta   = []byte("m|")
	pfxExpiry = []byte("x|")
)

var sourceRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_.:-]{0,31}$`)

// ValidSource reports whether s can be used as a source id: 1–32 characters
// of lower-case letters, digits and _ . : -, starting with a letter or digit.
func ValidSource(s string) bool { return sourceRE.MatchString(s) }

// ReservedSource reports whether s is kept for VT-DB itself ("system:...").
// Clients can't be given such an id.
func ReservedSource(s string) bool { return strings.HasPrefix(s, "system:") }

func cat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func stringKey(k string) []byte { return cat(pfxString, []byte(k)) }
func metaKey(k string) []byte   { return cat(pfxMeta, []byte(k)) }

func hashPrefix(k string) []byte {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(k)))
	return cat(pfxHash, l[:], []byte(k))
}

func hashKey(k, field string) []byte { return cat(hashPrefix(k), []byte(field)) }

func expiryKey(at int64, k string) []byte {
	var t [8]byte
	binary.BigEndian.PutUint64(t[:], uint64(at))
	return cat(pfxExpiry, t[:], []byte(k))
}

// Stamp is the provenance carried by every stored value.
type Stamp struct {
	Source string
	Time   int64 // commit time, Unix milliseconds
}

func encodeRecord(st Stamp, payload []byte) []byte {
	out := make([]byte, 0, 2+len(st.Source)+8+len(payload))
	out = append(out, recVersion, byte(len(st.Source)))
	out = append(out, st.Source...)
	out = binary.BigEndian.AppendUint64(out, uint64(st.Time))
	return append(out, payload...)
}

var errBadRecord = errors.New("store: malformed record")

func decodeRecord(b []byte) (Stamp, []byte, error) {
	if len(b) < 2 || b[0] != recVersion {
		return Stamp{}, nil, errBadRecord
	}
	n := int(b[1])
	if n == 0 || n > maxSourceLen || len(b) < 2+n+8 {
		return Stamp{}, nil, errBadRecord
	}
	src := string(b[2 : 2+n])
	t := int64(binary.BigEndian.Uint64(b[2+n:]))
	return Stamp{Source: src, Time: t}, b[2+n+8:], nil
}

type metaRec struct {
	typ   byte
	exp   int64 // Unix ms; 0 = no expiry
	stamp Stamp
}

func encodeMeta(st Stamp, typ byte, exp int64) []byte {
	var p [9]byte
	p[0] = typ
	binary.BigEndian.PutUint64(p[1:], uint64(exp))
	return encodeRecord(st, p[:])
}

func decodeMeta(b []byte) (metaRec, error) {
	st, p, err := decodeRecord(b)
	if err != nil {
		return metaRec{}, err
	}
	if len(p) != 9 || (p[0] != typeString && p[0] != typeHash) {
		return metaRec{}, fmt.Errorf("%w: bad meta payload", errBadRecord)
	}
	exp := int64(binary.BigEndian.Uint64(p[1:]))
	if exp < 0 {
		return metaRec{}, fmt.Errorf("%w: negative expiry", errBadRecord)
	}
	return metaRec{typ: p[0], exp: exp, stamp: st}, nil
}
