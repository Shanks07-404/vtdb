package store

import (
	"fmt"
	"math"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
)

// ---- reference model: Redis semantics over Go maps, written separately ----

type mkey struct {
	typ    byte
	str    string
	fields map[string]string
	exp    int64
	meta   Stamp
	sst    Stamp
	fst    map[string]Stamp
}

type model struct {
	keys   map[string]*mkey
	lim    Limits
	deltas map[string]int64 // source|key|field -> sum of counter increments
}

func newModel(lim Limits) *model {
	return &model{keys: map[string]*mkey{}, lim: lim, deltas: map[string]int64{}}
}

func deltaKey(src, key, field string) string { return src + "|" + key + "|" + field }

func (m *model) live(k string, now int64) *mkey {
	e := m.keys[k]
	if e != nil && e.exp != 0 && e.exp <= now {
		delete(m.keys, k)
		return nil
	}
	return e
}

func mInt(s string) (int64, bool) {
	if s == "0" {
		return 0, true
	}
	if s == "" || s == "-" || strings.HasPrefix(s, "+") || strings.HasPrefix(s, "0") || strings.HasPrefix(s, "-0") {
		return 0, false
	}
	for i, c := range s {
		if !(c >= '0' && c <= '9') && !(i == 0 && c == '-') {
			return 0, false
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	return n, err == nil
}

func (m *model) exec(st Stamp, a []string) Reply {
	now := st.Time
	name := strings.ToUpper(a[0])
	arity := map[string]int{"PING": -1, "GET": 2, "SET": -3, "INCR": 2, "DEL": -2, "TTL": 2, "EXPIRE": -3, "HINCRBY": 4, "HGETALL": 2, "HLEN": 2}
	ar, ok := arity[name]
	if !ok {
		return unknown(a)
	}
	if (ar > 0 && len(a) != ar) || (ar < 0 && len(a) < -ar) || (name == "PING" && len(a) > 2) {
		return Reply{Err: "ERR wrong number of arguments for '" + strings.ToLower(a[0]) + "' command"}
	}
	tooLong := func(k string) bool { return len(k) > m.lim.MaxKey }
	errTooLong := Reply{Err: fmt.Sprintf("ERR key is longer than VT-DB's limit of %d bytes", m.lim.MaxKey)}
	switch name {
	case "PING":
		if len(a) == 2 {
			return Reply{Val: a[1]}
		}
		return Reply{Val: "PONG"}
	case "GET":
		e := m.live(a[1], now)
		if e == nil {
			return Reply{Val: nil}
		}
		if e.typ != typeString {
			return Reply{Err: errWrongType}
		}
		return Reply{Val: e.str}
	case "SET":
		var nx, xx, keep bool
		unit, arg := int64(0), ""
		for j := 3; j < len(a); j++ {
			o := strings.ToUpper(a[j])
			switch {
			case o == "NX" && !xx:
				nx = true
			case o == "XX" && !nx:
				xx = true
			case o == "KEEPTTL" && unit == 0:
				keep = true
			case (o == "EX" || o == "PX") && !keep && j+1 < len(a) && (unit == 0 || (o == "EX") == (unit == 1000)):
				unit = 1
				if o == "EX" {
					unit = 1000
				}
				arg = a[j+1]
				j++
			default:
				return Reply{Err: errSyntax}
			}
		}
		var exp int64
		if unit != 0 {
			n, ok := mInt(arg)
			if !ok {
				return Reply{Err: errNotInt}
			}
			if n <= 0 || n > math.MaxInt64/unit || n*unit > math.MaxInt64-now {
				return Reply{Err: "ERR invalid expire time in 'set' command"}
			}
			exp = now + n*unit
		}
		if tooLong(a[1]) {
			return errTooLong
		}
		if len(a[2]) > m.lim.MaxValue {
			return Reply{Err: fmt.Sprintf("ERR value is longer than VT-DB's limit of %d bytes", m.lim.MaxValue)}
		}
		e := m.live(a[1], now)
		if (nx && e != nil) || (xx && e == nil) {
			return Reply{Val: nil}
		}
		if keep && e != nil {
			exp = e.exp
		}
		m.keys[a[1]] = &mkey{typ: typeString, str: a[2], exp: exp, meta: st, sst: st}
		return Reply{Val: "OK"}
	case "INCR":
		e := m.live(a[1], now)
		if e != nil && e.typ != typeString {
			return Reply{Err: errWrongType}
		}
		var cur int64
		if e != nil {
			var ok bool
			if cur, ok = mInt(e.str); !ok {
				return Reply{Err: errNotInt}
			}
		} else if tooLong(a[1]) {
			return errTooLong
		}
		if cur == math.MaxInt64 {
			return Reply{Err: errOverflow}
		}
		cur++
		if e == nil {
			e = &mkey{typ: typeString, meta: st}
			m.keys[a[1]] = e
		}
		e.str, e.sst = strconv.FormatInt(cur, 10), st
		m.deltas[deltaKey(st.Source, a[1], "")]++
		return Reply{Val: cur}
	case "DEL":
		var n int64
		for _, k := range a[1:] {
			if m.live(k, now) != nil {
				delete(m.keys, k)
				n++
			}
		}
		return Reply{Val: n}
	case "TTL":
		e := m.live(a[1], now)
		switch {
		case e == nil:
			return Reply{Val: int64(-2)}
		case e.exp == 0:
			return Reply{Val: int64(-1)}
		}
		return Reply{Val: (e.exp - now + 500) / 1000}
	case "EXPIRE":
		f := map[string]bool{}
		for _, o := range a[3:] {
			u := strings.ToUpper(o)
			if u != "NX" && u != "XX" && u != "GT" && u != "LT" {
				return Reply{Err: "ERR Unsupported option " + o}
			}
			f[u] = true
		}
		if f["NX"] && (f["XX"] || f["GT"] || f["LT"]) {
			return Reply{Err: "ERR NX and XX, GT or LT options at the same time are not compatible"}
		}
		if f["GT"] && f["LT"] {
			return Reply{Err: "ERR GT and LT options at the same time are not compatible"}
		}
		n, ok := mInt(a[2])
		if !ok {
			return Reply{Err: errNotInt}
		}
		if n > math.MaxInt64/1000 || n < math.MinInt64/1000 || n*1000 > math.MaxInt64-now {
			return Reply{Err: "ERR invalid expire time in 'expire' command"}
		}
		when := now + n*1000
		e := m.live(a[1], now)
		if e == nil {
			return Reply{Val: int64(0)}
		}
		c := e.exp
		if (f["NX"] && c != 0) || (f["XX"] && c == 0) || (f["GT"] && (c == 0 || when <= c)) || (f["LT"] && c != 0 && when >= c) {
			return Reply{Val: int64(0)}
		}
		if when <= now {
			delete(m.keys, a[1])
		} else {
			e.exp, e.meta = when, st
		}
		return Reply{Val: int64(1)}
	case "HINCRBY":
		inc, ok := mInt(a[3])
		if !ok {
			return Reply{Err: errNotInt}
		}
		e := m.live(a[1], now)
		if e != nil && e.typ != typeHash {
			return Reply{Err: errWrongType}
		}
		if e == nil && tooLong(a[1]) {
			return errTooLong
		}
		if len(a[1])+len(a[2]) > m.lim.MaxKeyField {
			return Reply{Err: fmt.Sprintf("ERR hash key plus field is longer than VT-DB's limit of %d bytes", m.lim.MaxKeyField)}
		}
		var cur int64
		if e != nil {
			if s, ok := e.fields[a[2]]; ok {
				if cur, ok = mInt(s); !ok {
					return Reply{Err: errHashNotInt}
				}
			}
		}
		if (inc > 0 && cur > math.MaxInt64-inc) || (inc < 0 && cur < math.MinInt64-inc) {
			return Reply{Err: errOverflow}
		}
		if e == nil {
			e = &mkey{typ: typeHash, fields: map[string]string{}, fst: map[string]Stamp{}, meta: st}
			m.keys[a[1]] = e
		}
		e.fields[a[2]] = strconv.FormatInt(cur+inc, 10)
		e.fst[a[2]] = st
		m.deltas[deltaKey(st.Source, a[1], a[2])] += inc
		return Reply{Val: cur + inc}
	case "HGETALL":
		e := m.live(a[1], now)
		if e == nil {
			return Reply{Val: []string{}}
		}
		if e.typ != typeHash {
			return Reply{Err: errWrongType}
		}
		fs := make([]string, 0, len(e.fields))
		for f := range e.fields {
			fs = append(fs, f)
		}
		sort.Strings(fs)
		out := []string{}
		for _, f := range fs {
			out = append(out, f, e.fields[f])
		}
		return Reply{Val: out}
	case "HLEN":
		e := m.live(a[1], now)
		if e == nil {
			return Reply{Val: int64(0)}
		}
		if e.typ != typeHash {
			return Reply{Err: errWrongType}
		}
		return Reply{Val: int64(len(e.fields))}
	}
	panic(name)
}

// ---- random commands ----

type intner interface{ Intn(int) int }

type gen struct {
	r   intner
	lim Limits
}

func (g *gen) pick(xs ...string) string { return xs[g.r.Intn(len(xs))] }

func (g *gen) key() string {
	switch g.r.Intn(40) {
	case 0:
		return strings.Repeat("L", g.lim.MaxKey+1)
	case 1:
		return strings.Repeat("M", g.lim.MaxKey)
	}
	return g.pick("a", "b", "ab", "k:1", "k:2", "")
}

func (g *gen) field() string {
	if g.r.Intn(40) == 0 {
		return strings.Repeat("F", g.lim.MaxKeyField)
	}
	return g.pick("f", "g", "src:x", "open:y", "")
}

func (g *gen) intArg() string {
	return g.pick("1", "1", "-1", "5", "0", "100", "abc", "01", "-0", "+1", " 1",
		"9223372036854775807", "-9223372036854775808", "9223372036854775806", "99999999999999999999")
}

func (g *gen) secs() string {
	return g.pick("-5", "0", "1", "1", "2", "3", "5", "10", "60", "1000", "abc", "9223372036854775807", "-9223372036854775807", "9223372036854775")
}

func (g *gen) cmd() []string {
	cs := func(s string) string { // random case for names and options
		if g.r.Intn(4) == 0 {
			return strings.ToLower(s)
		}
		return s
	}
	switch g.r.Intn(14) {
	case 0:
		return []string{cs("GET"), g.key()}
	case 1, 2:
		a := []string{cs("SET"), g.key(), g.pick("v", "1", "-7", "9223372036854775806", "x y", "", "01", strings.Repeat("v", g.lim.MaxValue+g.r.Intn(2)))}
		for i := g.r.Intn(4); i > 0; i-- {
			switch g.r.Intn(7) {
			case 0:
				a = append(a, cs("NX"))
			case 1:
				a = append(a, cs("XX"))
			case 2, 3:
				a = append(a, cs("EX"), g.secs())
			case 4:
				a = append(a, cs("PX"), g.pick("1", "500", "1500", "0", "x"))
			case 5:
				a = append(a, cs("KEEPTTL"))
			case 6:
				a = append(a, g.pick("EX", "bogus"))
			}
		}
		return a
	case 3:
		return []string{cs("INCR"), g.key()}
	case 4:
		a := []string{cs("DEL")}
		for i := 1 + g.r.Intn(3); i > 0; i-- {
			a = append(a, g.key())
		}
		return a
	case 5:
		return []string{cs("TTL"), g.key()}
	case 6, 7:
		a := []string{cs("EXPIRE"), g.key(), g.secs()}
		if g.r.Intn(3) == 0 {
			a = append(a, g.pick("NX", "XX", "GT", "LT", "nx", "foo"))
			if g.r.Intn(3) == 0 {
				a = append(a, g.pick("NX", "XX", "GT", "LT"))
			}
		}
		return a
	case 8, 9, 10:
		return []string{cs("HINCRBY"), g.key(), g.field(), g.intArg()}
	case 11:
		return []string{cs("HGETALL"), g.key()}
	case 12:
		return []string{cs("HLEN"), g.key()}
	}
	switch g.r.Intn(5) {
	case 0:
		return []string{"PING"}
	case 1:
		return []string{"ping", "hi"}
	case 2:
		return []string{"NOPE", "x\ny"}
	case 3:
		return []string{"GET"}
	}
	return []string{"PING", "a", "b"}
}

// ---- comparison ----

type clock struct{ ms int64 }

func (c *clock) now() time.Time { return time.UnixMilli(c.ms) }

func openStore(t testing.TB, path string, ps int, c *clock) (*vtdb.DB, *Store) {
	t.Helper()
	db, err := vtdb.Open(path, &vtdb.Options{PageSize: ps, NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	return db, New(db, &Options{Now: c.now})
}

// compareState checks that the decoded records equal the model's live keys,
// stamps included. Keys the model considers gone may still be on disk only
// if they have expired and haven't been touched or swept since.
func compareState(t testing.TB, s *Store, m *model, now int64, swept bool) {
	t.Helper()
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
	commits, err := s.Commits(0, "", 0)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int64{}
	for _, c := range commits {
		for _, ch := range c.Changes {
			if ch.HasDelta {
				if ch.Cause != CauseWrite {
					t.Fatalf("commit %d: counter delta with cause %c", c.Txid, ch.Cause)
				}
				got[deltaKey(c.Stamp.Source, ch.Rec.Key, ch.Rec.Field)] += ch.Delta
			}
			if ch.Cause == CauseExpiry && c.Stamp.Source != SourceExpiry && ch.Kind != ChangeDelete {
				t.Fatalf("commit %d: expiry cause on a put", c.Txid)
			}
		}
	}
	for k, v := range m.deltas {
		if v == 0 {
			delete(m.deltas, k)
		}
	}
	for k, v := range got {
		if v == 0 {
			delete(got, k)
		}
	}
	if !reflect.DeepEqual(got, m.deltas) {
		t.Fatalf("per-source counter deltas from the log:\n got %v\nwant %v", got, m.deltas)
	}
	disk := map[string]*mkey{}
	err = s.Records(func(r Record) bool {
		if r.Kind != 's' && r.Kind != 'h' && r.Kind != 'm' {
			return true
		}
		e := disk[r.Key]
		if e == nil {
			e = &mkey{fields: map[string]string{}, fst: map[string]Stamp{}}
			disk[r.Key] = e
		}
		switch r.Kind {
		case 'm':
			e.typ, e.exp, e.meta = r.Type, r.Exp, r.Stamp
		case 's':
			e.str, e.sst = string(r.Value), r.Stamp
		case 'h':
			e.fields[r.Field], e.fst[r.Field] = string(r.Value), r.Stamp
		}
		return true
	})
	if err != nil {
		t.Fatal(err)
	}
	for k, d := range disk {
		if d.typ == typeString {
			d.fields, d.fst = nil, nil
		}
		want := m.keys[k]
		if want != nil && want.exp != 0 && want.exp <= now {
			want = nil
		}
		if want == nil {
			if d.exp == 0 || d.exp > now {
				t.Fatalf("key %q is live on disk but not in the model: %+v", k, d)
			}
			if swept {
				t.Fatalf("expired key %q survived a sweep", k)
			}
			continue
		}
		if !reflect.DeepEqual(d, want) {
			t.Fatalf("key %q:\n disk  %+v\n model %+v", k, d, want)
		}
	}
	for k, e := range m.keys {
		if (e.exp == 0 || e.exp > now) && disk[k] == nil {
			t.Fatalf("key %q missing on disk", k)
		}
	}
}

func runModel(t testing.TB, seed int64, ps, pipelines int, path string) {
	c := &clock{ms: 1_700_000_000_000}
	db, s := openStore(t, path, ps, c)
	defer func() { db.Close() }()
	m := newModel(s.Limits())
	g := &gen{r: rand.New(rand.NewSource(seed)), lim: s.Limits()}
	sources := []string{"site", "admin", "migration"}
	for p := 0; p < pipelines; p++ {
		c.ms += int64(g.r.Intn(2500))
		src := sources[g.r.Intn(len(sources))]
		cmds := make([][]string, 1+g.r.Intn(6))
		for i := range cmds {
			cmds[i] = g.cmd()
		}
		got, err := s.Exec(src, cmds)
		if err != nil {
			t.Fatalf("pipeline %d: %v", p, err)
		}
		st := Stamp{Source: src, Time: c.ms}
		for i, cmd := range cmds {
			want := m.exec(st, cmd)
			if !reflect.DeepEqual(got[i], want) {
				t.Fatalf("pipeline %d cmd %d %q:\n got  %#v\n want %#v", p, i, cmd, got[i], want)
			}
		}
		swept := false
		switch g.r.Intn(25) {
		case 0:
			if _, err := s.Sweep(1 << 30); err != nil {
				t.Fatal(err)
			}
			swept = true
		case 1:
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db, s = openStore(t, path, ps, c)
		}
		if swept || p%50 == 0 {
			compareState(t, s, m, c.ms, swept)
		}
	}
	compareState(t, s, m, c.ms, false)
}

func TestModel(t *testing.T) {
	for _, ps := range []int{512, 4096} {
		for seed := int64(1); seed <= 3; seed++ {
			t.Run(fmt.Sprintf("ps%d/seed%d", ps, seed), func(t *testing.T) {
				runModel(t, seed, ps, 1500, filepath.Join(t.TempDir(), "m.vtdb"))
			})
		}
	}
}
