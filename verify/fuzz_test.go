package verify

import (
	"strings"
	"testing"
	"time"
)

// FuzzPolicy: arbitrary pipelines (one command per line, arguments split
// on spaces) through every portfolio verifier, against a day hash with
// arbitrary contents. Nothing may panic, and a rejected pipeline must say why.
func FuzzPolicy(f *testing.F) {
	f.Add("HINCRBY vt3:2026-12-03 visit 1\nHINCRBY vt3:2026-12-03 src:x 1\nHINCRBY vt3:2026-12-03 dev:touch 1\nEXPIRE vt3:2026-12-03 34560000", "visit=3\ncv=99")
	f.Add("SET vt3:rl:abcdefghijklmnopqrstuv 0 EX 60 NX\nINCR vt3:rl:abcdefghijklmnopqrstuv", "")
	f.Add("DEL vt3:2026-12-03 other", "dwell:skills=-5\nopen:skills=x")
	f.Add("HINCRBY vt3:2026-13-45 cv 99999999999999999999", "")
	p := NewPortfolioPolicy(PortfolioConfig{}, "admin")
	at := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, pipeline, hash string) {
		var cmds [][]string
		for _, line := range strings.Split(pipeline, "\n") {
			if c := strings.Fields(line); len(c) > 0 {
				cmds = append(cmds, c)
			}
		}
		if len(cmds) == 0 {
			return
		}
		h := map[string]string{}
		for _, kv := range strings.Split(hash, "\n") {
			k, v, _ := strings.Cut(kv, "=")
			h[k] = v
		}
		w := NewWrite("site", at, cmds)
		if !p.Applies(w) {
			return
		}
		d, err := p.Check(w, memView{"vt3:2026-12-03": h})
		if err != nil {
			t.Fatal(err)
		}
		p.Observe(w, d.Action)
		if d.Action != Accept && len(d.Reasons()) == 0 {
			t.Fatalf("%v without a reason", d.Action)
		}
	})
}
