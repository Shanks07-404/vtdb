package compat

import (
	"math/rand"
	"strings"
	"time"
)

// Keys are namespaced by a per-run prefix, so a run never touches other data
// on a shared Redis and can clean up after itself.

var keyNames = []string{"a", "b", "ab", "day", "rl", "", "ünï", "sp ace"}
var fieldNames = []string{"f", "g", "src:direct", "open:cv", "", "ünï"}

func ns(prefix string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = prefix + n
	}
	return out
}

// Cleanup deletes every key a run may have created.
func Cleanup(prefix string) Step {
	cmd := append([]string{"DEL"}, ns(prefix, keyNames)...)
	return Step{Cmds: [][]string{cmd, append([]string{"DEL"}, ns(prefix, []string{"s", "h", "n", "x", "t", "w"})...)}}
}

// Scripted covers each supported command, each error path, and the edge
// cases of integer parsing, options and expiry, deterministically.
func Scripted(prefix string) []Step {
	k := func(n string) string { return prefix + n }
	s, h, n, x, t, w := k("s"), k("h"), k("n"), k("x"), k("t"), k("w")
	c := func(a ...string) []string { return a }
	p := func(cmds ...[]string) Step { return Step{Cmds: cmds} }
	steps := []Step{
		Cleanup(prefix),
		// The portfolio's own calls.
		p(c("HINCRBY", h, "src:direct", "1"), c("HINCRBY", h, "open:cv", "1"), c("EXPIRE", h, "34560000")),
		p(c("HLEN", h), c("HGETALL", h), c("HGETALL", k("missing")), c("TTL", h)),
		p(c("SET", n, "0", "EX", "60", "NX"), c("INCR", n), c("SET", n, "0", "EX", "60", "NX"), c("INCR", n), c("TTL", n)),
		// Strings and counters.
		p(c("GET", s), c("SET", s, "v"), c("GET", s), c("TTL", s), c("set", s, "w", "xx"), c("GET", s)),
		p(c("SET", s, "1", "NX"), c("SET", k("new"), "1", "XX"), c("GET", k("new")), c("DEL", k("new"))),
		p(c("INCR", s), c("SET", s, "9223372036854775806"), c("INCR", s), c("INCR", s), c("GET", s)),
		p(c("SET", s, "-9223372036854775808"), c("INCR", s), c("SET", s, "01"), c("INCR", s), c("SET", s, "-0"), c("INCR", s)),
		p(c("SET", s, "+1"), c("INCR", s), c("SET", s, " 1"), c("INCR", s), c("SET", s, "1 "), c("INCR", s), c("SET", s, ""), c("INCR", s)),
		p(c("SET", s, "99999999999999999999"), c("INCR", s), c("SET", s, "1.5"), c("INCR", s), c("SET", s, "0"), c("INCR", s)),
		// SET options.
		p(c("SET", s, "v", "EX", "100"), c("TTL", s), c("SET", s, "v", "KEEPTTL"), c("TTL", s), c("SET", s, "v"), c("TTL", s)),
		p(c("SET", s, "v", "PX", "100000"), c("TTL", s), c("SET", s, "v", "ex", "5", "EX", "200"), c("TTL", s)),
		p(c("SET", s, "v", "PX", "100700"), c("TTL", s), c("SET", s, "v", "PX", "100300"), c("TTL", s)),
		p(c("SET", s, "v", "EX", "0"), c("SET", s, "v", "EX", "-1"), c("SET", s, "v", "EX", "abc"), c("SET", s, "v", "EX", "9223372036854775807")),
		p(c("SET", s, "v", "PX", "9223372036854775807"), c("SET", s, "v", "EX", "9223372036854775")),
		p(c("SET", s, "v", "NX", "XX"), c("SET", s, "v", "XX", "NX"), c("SET", s, "v", "EX", "1", "PX", "1"), c("SET", s, "v", "EX", "1", "KEEPTTL")),
		p(c("SET", s, "v", "KEEPTTL", "EX", "1"), c("SET", s, "v", "EX"), c("SET", s, "v", "bogus"), c("SET", s, "v", "NX", "NX"), c("SET", s), c("SET")),
		// Hashes.
		p(c("HINCRBY", x, "f", "5"), c("HINCRBY", x, "f", "-7"), c("HINCRBY", x, "g", "0"), c("HLEN", x), c("HGETALL", x)),
		p(c("HINCRBY", x, "f", "abc"), c("HINCRBY", x, "f", "1.5"), c("HINCRBY", x, "f", "9223372036854775807"), c("HINCRBY", x, "f", "9223372036854775807")),
		p(c("HINCRBY", x, "m", "-9223372036854775808"), c("HINCRBY", x, "m", "-1"), c("HINCRBY", x, "f"), c("HINCRBY", x, "f", "1", "2")),
		p(c("HINCRBY", k(""), "", "1"), c("HGETALL", k("")), c("HINCRBY", k("ünï"), "ünï", "3"), c("HGETALL", k("ünï"))),
		// Wrong types.
		p(c("GET", x), c("INCR", x), c("HINCRBY", s, "f", "1"), c("HGETALL", s), c("HLEN", s), c("TTL", x), c("EXPIRE", x, "100")),
		p(c("SET", x, "now a string"), c("GET", x), c("HLEN", x), c("TTL", x)),
		// EXPIRE and its options (values far apart, so timing can't matter).
		p(c("SET", t, "v"), c("EXPIRE", t, "100", "XX"), c("EXPIRE", t, "100", "NX"), c("EXPIRE", t, "100", "NX"), c("TTL", t)),
		p(c("EXPIRE", t, "200", "GT"), c("TTL", t), c("EXPIRE", t, "50", "GT"), c("EXPIRE", t, "50", "LT"), c("TTL", t), c("EXPIRE", t, "500", "lt")),
		p(c("SET", t, "v"), c("EXPIRE", t, "100", "GT"), c("EXPIRE", t, "100", "LT"), c("TTL", t), c("EXPIRE", t, "100", "XX"), c("TTL", t)),
		p(c("EXPIRE", t, "1", "NX", "XX"), c("EXPIRE", t, "1", "GT", "LT"), c("EXPIRE", t, "1", "foo"), c("EXPIRE", t, "abc"), c("EXPIRE", t)),
		p(c("EXPIRE", t, "9223372036854775807"), c("EXPIRE", t, "-9223372036854775807"), c("EXPIRE", t, "9223372036854775")),
		p(c("EXPIRE", k("missing"), "100"), c("EXPIRE", t, "0"), c("GET", t), c("TTL", t), c("SET", t, "v"), c("EXPIRE", t, "-5"), c("TTL", t)),
		p(c("HINCRBY", t, "f", "1"), c("EXPIRE", t, "-1"), c("HGETALL", t), c("HLEN", t)),
		// DEL, TTL, PING.
		p(c("SET", k("a"), "1"), c("HINCRBY", k("b"), "f", "1"), c("DEL", k("a"), k("b"), k("a"), k("missing")), c("DEL", k("a")), c("DEL")),
		p(c("TTL", k("missing")), c("PING"), c("PING", "hello"), c("ping", "a", "b"), c("TTL"), c("GET"), c("GET", "a", "b")),
		// Unknown commands and Redis's message truncation.
		p(c("NOPE"), c("nope", "a", "b"), c("NOPE", strings.Repeat("x", 200)), c("Nope2", strings.Repeat("y", 100), strings.Repeat("z", 100))),
		p(c("NOPE"+strings.Repeat("Q", 150), "a"), c("nope\nbad", "line\nbreak", "\r\nedge\r\n")),
		// Real expiry: lazy on read.
		{Cmds: [][]string{c("SET", s, "v", "PX", "150"), c("HINCRBY", h, "f", "1"), c("EXPIRE", h, "1")}, Sleep: 1200 * time.Millisecond},
		p(c("GET", s), c("TTL", s), c("HGETALL", h), c("HLEN", h), c("TTL", h), c("SET", s, "v", "PX", "100", "NX")),
		{Cmds: [][]string{c("SET", w, "0", "PX", "200", "NX"), c("INCR", w), c("INCR", w), c("TTL", w)}, Sleep: 300 * time.Millisecond},
		p(c("SET", w, "0", "PX", "200", "NX"), c("INCR", w), c("GET", w), c("TTL", w)),
		Cleanup(prefix),
	}
	return steps
}

// Random generates n pipelines over a small key space. Expiries are either
// immediate (0 or negative) or at least 100 s away, so the outcome never
// depends on which server reads its clock first.
func Random(prefix string, seed int64, n int) []Step {
	r := rand.New(rand.NewSource(seed))
	pick := func(xs ...string) string { return xs[r.Intn(len(xs))] }
	keys := ns(prefix, keyNames)
	key := func() string { return keys[r.Intn(len(keys))] }
	field := func() string { return fieldNames[r.Intn(len(fieldNames))] }
	num := func() string {
		return pick("1", "1", "2", "-1", "0", "100", "abc", "01", "-0", "+3", "1.5", "",
			"9223372036854775807", "-9223372036854775808", "9223372036854775806", "99999999999999999999")
	}
	secs := func() string { return pick("-5", "0", "100", "150", "1000", "86400", "x", "9223372036854775807") }
	name := func(s string) string {
		if r.Intn(3) == 0 {
			return strings.ToLower(s)
		}
		return s
	}
	cmd := func() []string {
		switch r.Intn(13) {
		case 0:
			return []string{name("GET"), key()}
		case 1, 2:
			a := []string{name("SET"), key(), pick("v", "1", "0", "-3", "9223372036854775807", "", "x y", "01")}
			for i := r.Intn(3); i > 0; i-- {
				switch r.Intn(6) {
				case 0:
					a = append(a, name("NX"))
				case 1:
					a = append(a, name("XX"))
				case 2, 3:
					a = append(a, name("EX"), secs())
				case 4:
					a = append(a, name("PX"), pick("100000", "0", "x"))
				case 5:
					a = append(a, name("KEEPTTL"))
				}
			}
			return a
		case 3:
			return []string{name("INCR"), key()}
		case 4:
			a := []string{name("DEL")}
			for i := 1 + r.Intn(3); i > 0; i-- {
				a = append(a, key())
			}
			return a
		case 5:
			return []string{name("TTL"), key()}
		case 6:
			a := []string{name("EXPIRE"), key(), secs()}
			if r.Intn(4) == 0 {
				a = append(a, pick("NX", "XX", "nx", "bogus"))
			}
			return a
		case 7, 8, 9:
			return []string{name("HINCRBY"), key(), field(), num()}
		case 10:
			return []string{name("HGETALL"), key()}
		case 11:
			return []string{name("HLEN"), key()}
		}
		return [][]string{{"PING"}, {"PING", "x"}, {"NOPE", key()}, {"GET"}}[r.Intn(4)]
	}
	steps := []Step{Cleanup(prefix)}
	for i := 0; i < n; i++ {
		cmds := make([][]string, 1+r.Intn(6))
		for j := range cmds {
			cmds[j] = cmd()
		}
		steps = append(steps, Step{Cmds: cmds, LooseTTL: true})
	}
	return append(steps, Cleanup(prefix))
}
