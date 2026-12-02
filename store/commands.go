package store

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/btree"
)

// Error replies, worded exactly as Redis 7 words them.
const (
	errWrongType  = "WRONGTYPE Operation against a key holding the wrong kind of value"
	errNotInt     = "ERR value is not an integer or out of range"
	errHashNotInt = "ERR hash value is not an integer"
	errOverflow   = "ERR increment or decrement would overflow"
	errSyntax     = "ERR syntax error"
)

type command struct {
	arity int // Redis convention: n = exactly n args (with the name), -n = at least n
	fn    func(o *op, a []string) (Reply, error)
}

var commands map[string]command

func init() {
	commands = map[string]command{
		"PING":    {-1, cmdPing},
		"GET":     {2, cmdGet},
		"SET":     {-3, cmdSet},
		"INCR":    {2, cmdIncr},
		"DEL":     {-2, cmdDel},
		"TTL":     {2, cmdTTL},
		"EXPIRE":  {-3, cmdExpire},
		"HINCRBY": {4, cmdHincrby},
		"HGETALL": {2, cmdHgetall},
		"HLEN":    {2, cmdHlen},
	}
}

// op is one pipeline's view of the transaction.
type op struct {
	tx       *vtdb.Tx
	now      int64 // one clock reading for the whole pipeline
	stamp    Stamp
	lim      Limits
	base     btree.Hash // root hash the transaction started from
	maxValue int        // largest tree value (for log entries)
	changes  []Change   // this commit's log
}

func val(v any) Reply     { return Reply{Val: v} }
func fail(e string) Reply { return Reply{Err: e} }
func failf(f string, a ...any) Reply {
	return Reply{Err: sanitize(fmt.Sprintf(f, a...))}
}

// sanitize mirrors Redis's addReplyErrorFormat: trim CR/LF at both ends,
// replace the rest with spaces.
func sanitize(s string) string {
	s = strings.Trim(s, "\r\n")
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

func (o *op) exec(a []string) (Reply, error) {
	if len(a) == 0 {
		return fail("ERR empty command"), nil
	}
	c, ok := commands[strings.ToUpper(a[0])]
	if !ok {
		return unknown(a), nil
	}
	if (c.arity > 0 && len(a) != c.arity) || (c.arity < 0 && len(a) < -c.arity) {
		return arityErr(a[0]), nil
	}
	return c.fn(o, a)
}

func arityErr(name string) Reply {
	return fail("ERR wrong number of arguments for '" + strings.ToLower(name) + "' command")
}

// unknown builds Redis's unknown-command error, truncation included.
func unknown(a []string) Reply {
	name := a[0]
	if len(name) > 128 {
		name = name[:128]
	}
	var args strings.Builder
	for _, s := range a[1:] {
		if args.Len() >= 128 {
			break
		}
		if room := 128 - args.Len(); len(s) > room {
			s = s[:room]
		}
		args.WriteString("'" + s + "' ")
	}
	return failf("ERR unknown command '%s', with args beginning with: %s", name, args.String())
}

// parseInt accepts exactly what Redis's string2ll accepts: an optional minus
// sign and digits, no leading zeros, no "+", no "-0", no spaces, int64 range.
func parseInt(s string) (int64, bool) {
	if s == "0" {
		return 0, true
	}
	d := s
	if strings.HasPrefix(d, "-") {
		d = d[1:]
	}
	if d == "" || d[0] < '1' || d[0] > '9' {
		return 0, false
	}
	for i := 1; i < len(d); i++ {
		if d[i] < '0' || d[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func addOverflows(a, b int64) bool {
	return (b < 0 && a < 0 && b < math.MinInt64-a) || (b > 0 && a > 0 && b > math.MaxInt64-a)
}

// lookup returns the live metadata of key. An expired key is deleted on the
// spot (lazy expiry) and reported as missing.
func (o *op) lookup(key string) (metaRec, bool, error) {
	if len(key) > o.lim.MaxKey {
		return metaRec{}, false, nil // can never have been stored
	}
	v, ok, err := o.tx.Get(metaKey(key))
	if err != nil || !ok {
		return metaRec{}, false, err
	}
	m, err := decodeMeta(v)
	if err != nil {
		return metaRec{}, false, fmt.Errorf("%w: metadata of %q: %v", ErrLayout, key, err)
	}
	if m.exp != 0 && m.exp <= o.now {
		return metaRec{}, false, o.purge(key, m, CauseExpiry)
	}
	return m, true, nil
}

// purge deletes every record of key.
func (o *op) purge(key string, m metaRec, cause byte) error {
	switch m.typ {
	case typeString:
		if err := o.del(stringKey(key), cause); err != nil {
			return err
		}
	case typeHash:
		if err := o.deleteFields(key, cause); err != nil {
			return err
		}
	}
	if err := o.del(metaKey(key), cause); err != nil {
		return err
	}
	if m.exp != 0 {
		if _, err := o.tx.Delete(expiryKey(m.exp, key)); err != nil {
			return err
		}
	}
	return nil
}

func (o *op) deleteFields(key string, cause byte) error {
	var ks [][]byte
	if err := o.tx.ScanPrefix(hashPrefix(key), func(k, _ []byte) bool {
		ks = append(ks, bytes.Clone(k))
		return true
	}); err != nil {
		return err
	}
	for _, k := range ks {
		if err := o.del(k, cause); err != nil {
			return err
		}
	}
	return nil
}

// writeMeta stores key's metadata stamped with this pipeline's source and
// keeps the expiry index in step. old is the live metadata, or nil.
func (o *op) writeMeta(key string, old *metaRec, typ byte, exp int64) error {
	if old != nil && old.exp != 0 && old.exp != exp {
		if _, err := o.tx.Delete(expiryKey(old.exp, key)); err != nil {
			return err
		}
	}
	if exp != 0 && (old == nil || old.exp != exp) {
		if err := o.tx.Put(expiryKey(exp, key), nil); err != nil {
			return err
		}
	}
	return o.put(metaKey(key), encodeMeta(o.stamp, typ, exp), CauseWrite, nil)
}

func (o *op) readPayload(k []byte) ([]byte, bool, error) {
	v, ok, err := o.tx.Get(k)
	if err != nil || !ok {
		return nil, ok, err
	}
	_, p, err := decodeRecord(v)
	if err != nil {
		return nil, false, fmt.Errorf("%w: record %q: %v", ErrLayout, k, err)
	}
	return p, true, nil
}

func (o *op) keyTooLong(key string) (Reply, bool) {
	if len(key) > o.lim.MaxKey {
		return failf("ERR key is longer than VT-DB's limit of %d bytes", o.lim.MaxKey), true
	}
	return Reply{}, false
}

// ---- commands ----

func cmdPing(o *op, a []string) (Reply, error) {
	switch len(a) {
	case 1:
		return val("PONG"), nil
	case 2:
		return val(a[1]), nil
	}
	return arityErr(a[0]), nil
}

func cmdGet(o *op, a []string) (Reply, error) {
	m, ok, err := o.lookup(a[1])
	if err != nil || !ok {
		return val(nil), err
	}
	if m.typ != typeString {
		return fail(errWrongType), nil
	}
	p, ok, err := o.readPayload(stringKey(a[1]))
	if err == nil && !ok {
		err = fmt.Errorf("%w: string %q has metadata but no value", ErrLayout, a[1])
	}
	return val(string(p)), err
}

// SET key value [NX|XX] [EX seconds|PX milliseconds|KEEPTTL]
func cmdSet(o *op, a []string) (Reply, error) {
	key, value := a[1], a[2]
	var nx, xx, keepTTL bool
	var unit int64 // 0 none, 1000 EX, 1 PX
	var expArg string
	for j := 3; j < len(a); j++ {
		opt := strings.ToUpper(a[j])
		next := j+1 < len(a)
		switch {
		case opt == "NX" && !xx:
			nx = true
		case opt == "XX" && !nx:
			xx = true
		case opt == "KEEPTTL" && unit == 0:
			keepTTL = true
		case opt == "EX" && !keepTTL && unit != 1 && next:
			unit, expArg = 1000, a[j+1]
			j++
		case opt == "PX" && !keepTTL && unit != 1000 && next:
			unit, expArg = 1, a[j+1]
			j++
		case opt == "GET" || opt == "EXAT" || opt == "PXAT":
			return failf("ERR VT-DB does not support the SET option %s", opt), nil
		default:
			return fail(errSyntax), nil
		}
	}
	var exp int64
	if unit != 0 {
		n, ok := parseInt(expArg)
		if !ok {
			return fail(errNotInt), nil
		}
		if n <= 0 || (unit == 1000 && n > math.MaxInt64/1000) || n*unit > math.MaxInt64-o.now {
			return fail("ERR invalid expire time in 'set' command"), nil
		}
		exp = o.now + n*unit
	}
	if r, bad := o.keyTooLong(key); bad {
		return r, nil
	}
	if len(value) > o.lim.MaxValue {
		return failf("ERR value is longer than VT-DB's limit of %d bytes", o.lim.MaxValue), nil
	}
	m, exists, err := o.lookup(key)
	if err != nil {
		return Reply{}, err
	}
	if (nx && exists) || (xx && !exists) {
		return val(nil), nil
	}
	var old *metaRec
	if exists {
		old = &m
		if keepTTL {
			exp = m.exp
		}
		if m.typ == typeHash {
			if err := o.deleteFields(key, CauseWrite); err != nil {
				return Reply{}, err
			}
		}
	}
	if err := o.put(stringKey(key), encodeRecord(o.stamp, []byte(value)), CauseWrite, nil); err != nil {
		return Reply{}, err
	}
	return val("OK"), o.writeMeta(key, old, typeString, exp)
}

func cmdIncr(o *op, a []string) (Reply, error) {
	key := a[1]
	m, exists, err := o.lookup(key)
	if err != nil {
		return Reply{}, err
	}
	var cur int64
	if exists {
		if m.typ != typeString {
			return fail(errWrongType), nil
		}
		p, ok, err := o.readPayload(stringKey(key))
		if err != nil {
			return Reply{}, err
		}
		if !ok {
			return Reply{}, fmt.Errorf("%w: string %q has metadata but no value", ErrLayout, key)
		}
		if cur, ok = parseInt(string(p)); !ok {
			return fail(errNotInt), nil
		}
	} else if r, bad := o.keyTooLong(key); bad {
		return r, nil
	}
	if addOverflows(cur, 1) {
		return fail(errOverflow), nil
	}
	cur++
	one := int64(1)
	if err := o.put(stringKey(key), encodeRecord(o.stamp, strconv.AppendInt(nil, cur, 10)), CauseWrite, &one); err != nil {
		return Reply{}, err
	}
	if !exists {
		if err := o.writeMeta(key, nil, typeString, 0); err != nil {
			return Reply{}, err
		}
	}
	return val(cur), nil
}

func cmdDel(o *op, a []string) (Reply, error) {
	var n int64
	for _, key := range a[1:] {
		m, ok, err := o.lookup(key)
		if err != nil {
			return Reply{}, err
		}
		if ok {
			if err := o.purge(key, m, CauseWrite); err != nil {
				return Reply{}, err
			}
			n++
		}
	}
	return val(n), nil
}

func cmdTTL(o *op, a []string) (Reply, error) {
	m, ok, err := o.lookup(a[1])
	switch {
	case err != nil:
		return Reply{}, err
	case !ok:
		return val(int64(-2)), nil
	case m.exp == 0:
		return val(int64(-1)), nil
	}
	return val((m.exp - o.now + 500) / 1000), nil
}

// EXPIRE key seconds [NX|XX|GT|LT]
func cmdExpire(o *op, a []string) (Reply, error) {
	var nx, xx, gt, lt bool
	for _, opt := range a[3:] {
		switch strings.ToUpper(opt) {
		case "NX":
			nx = true
		case "XX":
			xx = true
		case "GT":
			gt = true
		case "LT":
			lt = true
		default:
			return failf("ERR Unsupported option %s", opt), nil
		}
	}
	if nx && (xx || gt || lt) {
		return fail("ERR NX and XX, GT or LT options at the same time are not compatible"), nil
	}
	if gt && lt {
		return fail("ERR GT and LT options at the same time are not compatible"), nil
	}
	n, ok := parseInt(a[2])
	if !ok {
		return fail(errNotInt), nil
	}
	if n > math.MaxInt64/1000 || n < math.MinInt64/1000 || n*1000 > math.MaxInt64-o.now {
		return fail("ERR invalid expire time in 'expire' command"), nil
	}
	when := o.now + n*1000
	key := a[1]
	m, exists, err := o.lookup(key)
	if err != nil || !exists {
		return val(int64(0)), err
	}
	cur := m.exp
	if (nx && cur != 0) || (xx && cur == 0) || (gt && (cur == 0 || when <= cur)) || (lt && cur != 0 && when >= cur) {
		return val(int64(0)), nil
	}
	if when <= o.now {
		return val(int64(1)), o.purge(key, m, CauseWrite)
	}
	return val(int64(1)), o.writeMeta(key, &m, m.typ, when)
}

func cmdHincrby(o *op, a []string) (Reply, error) {
	key, field := a[1], a[2]
	incr, ok := parseInt(a[3])
	if !ok {
		return fail(errNotInt), nil
	}
	m, exists, err := o.lookup(key)
	if err != nil {
		return Reply{}, err
	}
	if exists && m.typ != typeHash {
		return fail(errWrongType), nil
	}
	if !exists {
		if r, bad := o.keyTooLong(key); bad {
			return r, nil
		}
	}
	if len(key)+len(field) > o.lim.MaxKeyField {
		return failf("ERR hash key plus field is longer than VT-DB's limit of %d bytes", o.lim.MaxKeyField), nil
	}
	hk := hashKey(key, field)
	var cur int64
	p, ok, err := o.readPayload(hk)
	if err != nil {
		return Reply{}, err
	}
	if ok {
		if cur, ok = parseInt(string(p)); !ok {
			return fail(errHashNotInt), nil
		}
	}
	if addOverflows(cur, incr) {
		return fail(errOverflow), nil
	}
	cur += incr
	if err := o.put(hk, encodeRecord(o.stamp, strconv.AppendInt(nil, cur, 10)), CauseWrite, &incr); err != nil {
		return Reply{}, err
	}
	if !exists {
		if err := o.writeMeta(key, nil, typeHash, 0); err != nil {
			return Reply{}, err
		}
	}
	return val(cur), nil
}

// HGETALL returns [field, value, ...] in field order (Redis uses its own
// internal order; clients treat the reply as a map).
func cmdHgetall(o *op, a []string) (Reply, error) {
	m, ok, err := o.lookup(a[1])
	if err != nil {
		return Reply{}, err
	}
	out := []string{}
	if !ok {
		return val(out), nil
	}
	if m.typ != typeHash {
		return fail(errWrongType), nil
	}
	pfx := hashPrefix(a[1])
	var bad error
	err = o.tx.ScanPrefix(pfx, func(k, v []byte) bool {
		_, p, err := decodeRecord(v)
		if err != nil {
			bad = fmt.Errorf("%w: hash field %q: %v", ErrLayout, k, err)
			return false
		}
		out = append(out, string(k[len(pfx):]), string(p))
		return true
	})
	if err == nil {
		err = bad
	}
	return val(out), err
}

func cmdHlen(o *op, a []string) (Reply, error) {
	m, ok, err := o.lookup(a[1])
	if err != nil || !ok {
		return val(int64(0)), err
	}
	if m.typ != typeHash {
		return fail(errWrongType), nil
	}
	var n int64
	err = o.tx.ScanPrefix(hashPrefix(a[1]), func(_, _ []byte) bool { n++; return true })
	return val(n), err
}
