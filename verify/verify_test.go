package verify

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb/internal/sitesim"
)

// memView applies accepted pipelines to plain maps, like the store would.
type memView map[string]map[string]string

func (m memView) HashGetAll(key string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range m[key] {
		out[k] = v
	}
	return out, nil
}

func (m memView) apply(cmds [][]string) {
	for _, c := range cmds {
		if strings.ToUpper(c[0]) == "HINCRBY" {
			h := m[c[1]]
			if h == nil {
				h = map[string]string{}
				m[c[1]] = h
			}
			cur, _ := strconv.ParseInt(h[c[2]], 10, 64)
			n, _ := strconv.ParseInt(c[3], 10, 64)
			h[c[2]] = strconv.FormatInt(cur+n, 10)
		}
	}
}

var day = time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC)

func check(t *testing.T, p *Policy, v memView, at time.Time, src string, cmds [][]string) Decision {
	t.Helper()
	w := NewWrite(src, at, cmds)
	if !p.Applies(w) {
		return Decision{}
	}
	d, err := p.Check(w, v)
	if err != nil {
		t.Fatal(err)
	}
	p.Observe(w, d.Action)
	if d.Action == Accept {
		v.apply(cmds)
	}
	return d
}

// A full day of honest site traffic (2,000 visitors) passes every verifier.
func TestHonestTrafficAccepted(t *testing.T) {
	p := NewPortfolioPolicy(PortfolioConfig{Projects: sitesim.Projects, Companies: sitesim.Companies}, "admin")
	v := memView{}
	sim := sitesim.New(1)
	n := 0
	for _, r := range sim.DayTraffic(day, 2000) {
		for _, pl := range r.Pipelines {
			if d := check(t, p, v, r.At, "site", pl); d.Action != Accept {
				t.Fatalf("honest request %v flagged: %v", r, d.Reasons())
			}
			n++
		}
	}
	st := p.Stats()
	if st["schema"].Checks == 0 || st["schema"].Checks != st["protocol"].Checks {
		t.Fatalf("stats %+v", st)
	}
	t.Logf("%d honest pipelines, all accepted; day has %d fields", n, len(v[sitesim.Key(sitesim.Day(day))]))
}

func TestVerdicts(t *testing.T) {
	at := day.Add(12 * time.Hour)
	k := sitesim.Key(sitesim.Day(at))
	visit := sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:direct", N: 1}, {Name: "dev:desktop", N: 1}})
	cases := []struct {
		name     string
		cmds     [][]string
		want     Action
		verifier string
	}{
		{"honest visit", visit, Accept, ""},
		{"honest rate limit", sitesim.RateLimit("abcdefghijklmnopqrstuv", 60), Accept, ""},
		{"unknown field", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "admin_override", N: 1}}), Reject, "schema"},
		{"big increment", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "cv", N: 50}}), Reject, "schema"},
		{"negative increment", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "email", N: -3}}), Reject, "schema"},
		{"dwell too long", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "open:skills", N: 1}, {Name: "dwell:skills", N: 31 * 60 * 1000}}), Reject, "schema"},
		{"unknown project", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "mission:not-a-project", N: 1}}), Reject, "schema"},
		{"other day", sitesim.Increment("2026-11-01", []sitesim.Field{{Name: "cmd:who", N: 1}}), Quarantine, "schema"},
		{"too many increments", func() [][]string {
			var f []sitesim.Field
			for i := 0; i < 101; i++ {
				f = append(f, sitesim.Field{Name: "cmd:nav", N: 1})
			}
			return sitesim.Increment(sitesim.Day(at), f)
		}(), Reject, "schema"},
		{"DEL of a day", [][]string{{"DEL", k}}, Reject, "protocol"},
		{"SET over a day", [][]string{{"SET", k, "x"}}, Reject, "protocol"},
		{"no EXPIRE", visit[:3], Quarantine, "protocol"},
		{"wrong TTL", append(visit[:3:3], []string{"EXPIRE", k, "60"}), Quarantine, "protocol"},
		{"visit without src", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "visit", N: 1}, {Name: "dev:touch", N: 1}}), Quarantine, "protocol"},
		{"src alone", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "src:linkedin", N: 1}}), Quarantine, "protocol"},
		{"site without src:other", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:direct", N: 1}, {Name: "dev:desktop", N: 1}, {Name: "site:evil.example", N: 1}}), Quarantine, "protocol"},
		{"two days", append(sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "cmd:nav", N: 1}}), []string{"HINCRBY", "vt3:2026-12-02", "cmd:nav", "1"}), Quarantine, "protocol"},
		{"other key", [][]string{{"SET", "something", "x"}}, Quarantine, "protocol"},
		{"rate limit, wrong window", sitesim.RateLimit("abcdefghijklmnopqrstuv", 99999), Quarantine, "protocol"},
	}
	for _, c := range cases {
		p := NewPortfolioPolicy(PortfolioConfig{Projects: sitesim.Projects}, "admin")
		d := check(t, p, memView{}, at, "site", c.cmds)
		if d.Action != c.want {
			t.Errorf("%s: %v, want %v (%v)", c.name, d.Action, c.want, d.Reasons())
			continue
		}
		if c.verifier != "" {
			found := false
			for _, f := range d.Findings {
				found = found || f.Verifier == c.verifier
			}
			if !found {
				t.Errorf("%s: flagged by %v, expected %s among them", c.name, d.Reasons(), c.verifier)
			}
		}
	}
	// Exempt sources and read-only pipelines are never checked.
	p := NewPortfolioPolicy(PortfolioConfig{}, "admin")
	if p.Applies(NewWrite("admin", at, [][]string{{"DEL", k}})) || p.Applies(NewWrite("site", at, sitesim.Read([]string{"2026-12-01"}))) {
		t.Fatal("exempt source or read-only pipeline checked")
	}
}

func TestCorrelation(t *testing.T) {
	at := day.Add(12 * time.Hour)
	d := sitesim.Day(at)
	p := NewPortfolioPolicy(PortfolioConfig{}, "admin")
	v := memView{}
	// 20 visits: cv allowed up to 0.25*20 + 5 = 10.
	for i := 0; i < 20; i++ {
		check(t, p, v, at, "site", sitesim.Increment(d, []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:direct", N: 1}, {Name: "dev:desktop", N: 1}}))
	}
	cv := sitesim.Increment(d, []sitesim.Field{{Name: "cv", N: 1}})
	for i := 1; i <= 10; i++ {
		if got := check(t, p, v, at, "site", cv); got.Action != Accept {
			t.Fatalf("cv %d of 10 flagged: %v", i, got.Reasons())
		}
	}
	got := check(t, p, v, at, "site", cv)
	if got.Action != Quarantine || got.Findings[0].Verifier != "correlation" {
		t.Fatalf("11th cv: %v %v", got.Action, got.Reasons())
	}
	// Unrelated traffic is not blocked by the violated cv relation.
	if got := check(t, p, v, at, "site", sitesim.Increment(d, []sitesim.Field{{Name: "cmd:who", N: 1}})); got.Action != Accept {
		t.Fatalf("unrelated write blocked: %v", got.Reasons())
	}
	// Dwell without an open.
	if got := check(t, p, v, at, "site", sitesim.Increment(d, []sitesim.Field{{Name: "dwell:research", N: 5000}})); got.Action != Quarantine {
		t.Fatalf("dwell without open: %v", got.Action)
	}
	check(t, p, v, at, "site", sitesim.Increment(d, []sitesim.Field{{Name: "open:research", N: 1}}))
	if got := check(t, p, v, at, "site", sitesim.Increment(d, []sitesim.Field{{Name: "dwell:research", N: 5000}})); got.Action != Accept {
		t.Fatalf("dwell after open: %v", got.Reasons())
	}
}

func TestHistoryRate(t *testing.T) {
	p := NewPortfolioPolicy(PortfolioConfig{RateFloor: 30}, "admin")
	v := memView{}
	start := day.Add(10 * time.Hour)
	ok := func(at time.Time, src string) Decision {
		return check(t, p, v, at, src, sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "cmd:nav", N: 1}}))
	}
	// An hour of 5/min builds a baseline.
	for m := 0; m < 60; m++ {
		for i := 0; i < 5; i++ {
			if d := ok(start.Add(time.Duration(m)*time.Minute+time.Duration(i)*time.Second), "site"); d.Action != Accept {
				t.Fatalf("baseline flagged: %v", d.Reasons())
			}
		}
	}
	// Then a burst of 200 in one minute: the first 30 pass (floor), the rest are quarantined.
	burst := start.Add(61 * time.Minute)
	q := 0
	for i := 0; i < 200; i++ {
		if d := ok(burst.Add(time.Duration(i)*200*time.Millisecond), "site"); d.Action == Quarantine {
			q++
		}
	}
	if q != 170 {
		t.Fatalf("quarantined %d of the burst, want 170", q)
	}
	// Another source is unaffected.
	if d := ok(burst, "partner"); d.Action != Accept {
		t.Fatal("rate is per source")
	}
}

// Regression (found by the attack evaluation): a flood that keeps going
// must not teach the baseline, not even through the part of it that is
// let through under the floor, or the limit creeps up minute by minute.
func TestHistoryFloodDoesNotRaiseItsOwnLimit(t *testing.T) {
	p := NewPortfolioPolicy(PortfolioConfig{RateFloor: 60}, "admin")
	v := memView{}
	start := day.Add(3 * time.Hour)
	accepted := 0
	for i := 0; i < 3000; i++ { // 300 per minute for 10 minutes
		at := start.Add(time.Duration(i) * 200 * time.Millisecond)
		if d := check(t, p, v, at, "site", sitesim.Increment(sitesim.Day(at), []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:x", N: 1}, {Name: "dev:touch", N: 1}})); d.Action == Accept {
			accepted++
		}
	}
	if accepted != 600 {
		t.Fatalf("%d of the flood accepted, want 60 a minute for 10 minutes", accepted)
	}
}
