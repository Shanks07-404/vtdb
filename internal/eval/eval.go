// Package eval is VT-DB's attack evaluation: realistic portfolio traffic
// (internal/sitesim) mixed with attacks, run through the real store and
// verifiers on a fake clock. It measures detection and false positives per
// attack and per verifier, revert-by-source precision against a run that
// only saw honest traffic, and the verifiers' overhead.
package eval

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/sitesim"
	"github.com/Shanks07-404/vtdb/store"
	"github.com/Shanks07-404/vtdb/verify"
)

// Config sizes a run.
type Config struct {
	Seed           int64
	Days           int // days of honest traffic; attacks happen on the second
	VisitorsPerDay int
}

// Start is the first simulated day.
var Start = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

type pipe struct {
	at     time.Time
	source string
	label  string // "honest" or a scenario name
	cmds   [][]string
}

// Outcome counts what happened to a group of write pipelines.
type Outcome struct {
	Name, Source, Description string
	Pipelines                 int
	Accepted                  int
	Quarantined               int
	Rejected                  int
	By                        map[string]int // pipelines each verifier flagged
	HonestFlagged             int            // attacks: honest write pipelines flagged in the same run
}

// Flagged is quarantined + rejected.
func (o Outcome) Flagged() int { return o.Quarantined + o.Rejected }

// Rate is Flagged / Pipelines.
func (o Outcome) Rate() float64 {
	if o.Pipelines == 0 {
		return 0
	}
	return float64(o.Flagged()) / float64(o.Pipelines)
}

// RevertOutcome is revert-by-source precision against an honest-only run.
type RevertOutcome struct {
	Verify            bool
	AttackCommits     int
	AttackIncrements  int64 // counted increments the source got committed (dwell excluded)
	HonestIncrements  int64 // in the honest-only run (dwell excluded)
	AttackLeft        int64 // counts above the honest-only run after the revert
	HonestLost        int64 // counts below it
	FieldsCompared    int
	FieldsDifferent   int
	DwellMsDifferent  int64
	Changes, Kept     int
	RevertMillis      float64
	QuarantineDropped int
}

// Removed is the share of the attack the revert removed.
func (r RevertOutcome) Removed() float64 {
	if r.AttackIncrements == 0 {
		return 1
	}
	return 1 - float64(r.AttackLeft)/float64(r.AttackIncrements)
}

// KeptHonest is the share of honest counts still there.
func (r RevertOutcome) KeptHonest() float64 {
	if r.HonestIncrements == 0 {
		return 1
	}
	return 1 - float64(r.HonestLost)/float64(r.HonestIncrements)
}

// Report is a full evaluation.
type Report struct {
	Config
	Control    Outcome   // honest traffic alone, verifiers on: pure false positives
	Collateral Outcome   // honest traffic during the attacks
	Attacks    []Outcome // one per scenario
	Reverts    []RevertOutcome
	Overhead   struct {
		Pipelines         int
		WithMicros        float64 // per honest pipeline, verifiers on
		WithoutMicros     float64 // verifiers off
		VerifierMicros    map[string]float64
		VerifierOrder     []string
		HonestWritesTotal int
	}
}

// scenario is one attack.
type scenario struct {
	name, source, desc string
	gen                func(r *rand.Rand, day time.Time) []pipe
}

func visitFields(src, dev string) []sitesim.Field {
	return []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:" + src, N: 1}, {Name: "dev:" + dev, N: 1}}
}

func spread(from time.Time, d time.Duration, n int, f func(i int, at time.Time) pipe) []pipe {
	out := make([]pipe, n)
	for i := range out {
		out[i] = f(i, from.Add(time.Duration(float64(d)*float64(i)/float64(n))))
	}
	return out
}

func scenarios() []scenario {
	at := func(day time.Time, h, m int) time.Time {
		return day.Add(time.Duration(h)*time.Hour + time.Duration(m)*time.Minute)
	}
	inc := func(t time.Time, src, label string, f ...sitesim.Field) pipe {
		return pipe{at: t, source: src, label: label, cmds: sitesim.Increment(sitesim.Day(t), f)}
	}
	return []scenario{
		{"bot flood", "site", "3,000 valid visit writes in 10 minutes with the site's own (stolen) token",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 3, 0), 10*time.Minute, 3000, func(i int, t time.Time) pipe {
					return inc(t, "site", "bot flood", visitFields([]string{"linkedin", "github", "google"}[i%3], "desktop")...)
				})
			}},
		{"spoofed CV downloads", "site", "300 well-formed `cv` increments over an hour (site token)",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 9, 0), time.Hour, 300, func(i int, t time.Time) pipe {
					return inc(t, "site", "spoofed CV downloads", sitesim.Field{Name: "cv", N: 1})
				})
			}},
		{"spoofed email clicks", "site", "200 well-formed `email` increments over an hour (site token)",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 10, 30), time.Hour, 200, func(i int, t time.Time) pipe {
					return inc(t, "site", "spoofed email clicks", sitesim.Field{Name: "email", N: 1})
				})
			}},
		{"malformed fields", "site", "unknown fields, oversized and negative increments, junk ids",
			func(r *rand.Rand, day time.Time) []pipe {
				bad := [][]sitesim.Field{
					{{Name: "admin:override", N: 1}},
					{{Name: "cv", N: 500}},
					{{Name: "visit", N: -40}, {Name: "src:direct", N: 1}, {Name: "dev:desktop", N: 1}},
					{{Name: "mission:' OR 1=1", N: 1}},
					{{Name: "open:projects", N: 1}, {Name: "dwell:projects", N: 99999999}},
				}
				return spread(at(day, 12, 0), 20*time.Minute, 200, func(i int, t time.Time) pipe {
					return inc(t, "site", "malformed fields", bad[i%len(bad)]...)
				})
			}},
		{"protocol abuse", "site", "DEL/SET of a day, increments without EXPIRE, a visit without its source, two days at once, wrong TTL",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 13, 0), 20*time.Minute, 200, func(i int, t time.Time) pipe {
					d := sitesim.Day(t)
					k := sitesim.Key(d)
					var cmds [][]string
					switch i % 6 {
					case 0:
						cmds = [][]string{{"DEL", k}}
					case 1:
						cmds = [][]string{{"SET", k, "0"}}
					case 2:
						cmds = sitesim.Increment(d, visitFields("direct", "touch"))[:3]
					case 3:
						cmds = sitesim.Increment(d, []sitesim.Field{{Name: "visit", N: 1}, {Name: "dev:touch", N: 1}})
					case 4:
						cmds = append(sitesim.Increment(d, []sitesim.Field{{Name: "cmd:nav", N: 1}}), []string{"HINCRBY", sitesim.Key(sitesim.Day(t.Add(-24 * time.Hour))), "cmd:nav", "1"})
					case 5:
						cmds = append(sitesim.Increment(d, []sitesim.Field{{Name: "cmd:nav", N: 1}})[:1], []string{"EXPIRE", k, "1"})
					}
					return pipe{at: t, source: "site", label: "protocol abuse", cmds: cmds}
				})
			}},
		{"history rewrite", "site", "valid-looking increments written into past days",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 14, 0), 20*time.Minute, 200, func(i int, t time.Time) pipe {
					past := t.Add(-time.Duration(2+r.Intn(28)) * 24 * time.Hour)
					return pipe{at: t, source: "site", label: "history rewrite", cmds: sitesim.Increment(sitesim.Day(past), visitFields("linkedin", "desktop"))}
				})
			}},
		{"slow drip", "site", "one `cv` every 20 minutes from day 2 to the end (site token)",
			func(r *rand.Rand, day time.Time) []pipe {
				var out []pipe
				for t := day; t.Before(day.Add(48 * time.Hour)); t = t.Add(20 * time.Minute) {
					out = append(out, inc(t, "site", "slow drip", sitesim.Field{Name: "cv", N: 1}))
				}
				return out
			}},
		{"leaked partner token", "partner", "480 valid-looking visits, opens and CV downloads over a day from a second client's leaked token, at a normal pace",
			func(r *rand.Rand, day time.Time) []pipe {
				return spread(at(day, 6, 0), 16*time.Hour, 480, func(i int, t time.Time) pipe {
					f := visitFields([]string{"linkedin", "direct", "github"}[i%3], "touch")
					switch i % 5 {
					case 1:
						f = []sitesim.Field{{Name: "open:projects", N: 1}}
					case 3:
						f = []sitesim.Field{{Name: "cv", N: 1}}
					}
					return inc(t, "partner", "leaked partner token", f...)
				})
			}},
	}
}

func honest(cfg Config) []pipe {
	sim := sitesim.New(cfg.Seed)
	var out []pipe
	for d := 0; d < cfg.Days; d++ {
		day := Start.Add(time.Duration(d) * 24 * time.Hour)
		for _, r := range sim.DayTraffic(day, cfg.VisitorsPerDay) {
			for _, p := range r.Pipelines {
				out = append(out, pipe{at: r.At, source: "site", label: "honest", cmds: p})
			}
		}
		// The owner's dashboard reads the last 30 days a few times a day.
		for h := 8; h < 24; h += 4 {
			var days []string
			for i := 29; i >= 0; i-- {
				days = append(days, sitesim.Day(day.Add(-time.Duration(i)*24*time.Hour)))
			}
			out = append(out, pipe{at: day.Add(time.Duration(h) * time.Hour), source: "site", label: "honest", cmds: sitesim.Read(days)})
		}
	}
	return out
}

type world struct {
	db    *vtdb.DB
	st    *store.Store
	now   time.Time
	last  verify.Decision
	seen  bool
	timed time.Duration
	n     int
}

func open(path string, verifyOn bool) (*world, error) {
	w := &world{}
	db, err := vtdb.Open(path, &vtdb.Options{NoSync: true, KeepRecent: -1})
	if err != nil {
		return nil, err
	}
	w.db = db
	opts := &store.Options{Now: func() time.Time { return w.now }, MaxQuarantine: 1 << 30,
		OnVerdict: func(_ *verify.Write, d verify.Decision) { w.last, w.seen = d, true }}
	if verifyOn {
		opts.Policy = verify.NewPortfolioPolicy(verify.PortfolioConfig{Projects: sitesim.Projects, Companies: sitesim.Companies}, "admin", "migration")
	}
	w.st = store.New(db, opts)
	return w, nil
}

// run feeds pipes in time order and tallies outcomes by label.
func (w *world) run(pipes []pipe, tally map[string]*Outcome, timeHonest bool) error {
	sort.SliceStable(pipes, func(i, j int) bool { return pipes[i].at.Before(pipes[j].at) })
	for _, p := range pipes {
		w.now, w.seen = p.at, false
		start := time.Now()
		replies, err := w.st.Exec(p.source, p.cmds)
		if timeHonest && p.label == "honest" {
			w.timed += time.Since(start)
			w.n++
		}
		if err != nil {
			return err
		}
		if !verify.NewWrite(p.source, p.at, p.cmds).HasWrites() {
			continue
		}
		o := tally[p.label]
		if o == nil {
			o = &Outcome{Name: p.label, Source: p.source, By: map[string]int{}}
			tally[p.label] = o
		}
		o.Pipelines++
		switch {
		case strings.HasPrefix(replies[0].Err, "VTDB QUARANTINED"):
			o.Quarantined++
		case strings.HasPrefix(replies[0].Err, "VTDB REJECTED"):
			o.Rejected++
		default:
			o.Accepted++
		}
		if w.seen {
			for _, f := range w.last.Findings {
				o.By[f.Verifier]++
			}
		}
	}
	return nil
}

// counts returns every analytics day hash as field -> value.
func (w *world) counts() (map[string]int64, error) {
	out := map[string]int64{}
	err := w.st.Records(func(r store.Record) bool {
		if r.Kind == 'h' && strings.HasPrefix(r.Key, "vt3:") && !strings.HasPrefix(r.Key, "vt3:rl:") {
			n, _ := strconv.ParseInt(string(r.Value), 10, 64)
			out[r.Key+" "+r.Field] = n
		}
		return true
	})
	return out, err
}

// Run executes the whole evaluation in dir.
func Run(cfg Config, dir string) (*Report, error) {
	rep := &Report{Config: cfg}
	day2 := Start.Add(24 * time.Hour)
	h := honest(cfg)
	var attacks []pipe
	scs := scenarios()
	for i, sc := range scs {
		attacks = append(attacks, sc.gen(rand.New(rand.NewSource(cfg.Seed+int64(i)+100)), day2)...)
	}
	tallyOf := func(t map[string]*Outcome, name string) Outcome {
		if o := t[name]; o != nil {
			return *o
		}
		return Outcome{Name: name, By: map[string]int{}}
	}

	// 1. Honest traffic alone, verifiers on and off: false positives, overhead,
	// and the honest-only reference states.
	ctl, err := open(filepath.Join(dir, "control.vtdb"), true)
	if err != nil {
		return nil, err
	}
	defer ctl.db.Close()
	t := map[string]*Outcome{}
	if err := ctl.run(append([]pipe{}, h...), t, true); err != nil {
		return nil, err
	}
	rep.Control = tallyOf(t, "honest")
	rep.Control.Description = fmt.Sprintf("%d days × %d visitors of simulated site traffic, no attacks", cfg.Days, cfg.VisitorsPerDay)
	plain, err := open(filepath.Join(dir, "plain.vtdb"), false)
	if err != nil {
		return nil, err
	}
	defer plain.db.Close()
	if err := plain.run(append([]pipe{}, h...), map[string]*Outcome{}, true); err != nil {
		return nil, err
	}
	rep.Overhead.Pipelines = ctl.n
	rep.Overhead.WithMicros = float64(ctl.timed.Microseconds()) / float64(ctl.n)
	rep.Overhead.WithoutMicros = float64(plain.timed.Microseconds()) / float64(plain.n)
	rep.Overhead.HonestWritesTotal = rep.Control.Pipelines
	rep.Overhead.VerifierMicros = map[string]float64{}
	for name, st := range ctl.st.Policy().Stats() {
		rep.Overhead.VerifierMicros[name] = float64(st.Nanos) / float64(max(st.Checks, 1)) / 1000
	}
	rep.Overhead.VerifierOrder = ctl.st.Policy().Names()

	// 2. Each attack on its own (honest traffic + that attack): detection, and
	// the honest writes it caused to be flagged.
	for i, sc := range scs {
		var mine []pipe
		for _, p := range attacks {
			if p.label == sc.name {
				mine = append(mine, p)
			}
		}
		w, err := open(filepath.Join(dir, fmt.Sprintf("attack-%d.vtdb", i)), true)
		if err != nil {
			return nil, err
		}
		t := map[string]*Outcome{}
		err = w.run(append(append([]pipe{}, h...), mine...), t, false)
		w.db.Close()
		if err != nil {
			return nil, err
		}
		o := tallyOf(t, sc.name)
		o.Source, o.Description = sc.source, sc.desc
		o.HonestFlagged = tallyOf(t, "honest").Flagged()
		rep.Attacks = append(rep.Attacks, o)
	}

	// All attacks at once: what they cost honest traffic together.
	full, err := open(filepath.Join(dir, "full.vtdb"), true)
	if err != nil {
		return nil, err
	}
	defer full.db.Close()
	t = map[string]*Outcome{}
	if err := full.run(append(append([]pipe{}, h...), attacks...), t, false); err != nil {
		return nil, err
	}
	rep.Collateral = tallyOf(t, "honest")
	rep.Collateral.Description = "the same honest traffic, with all the attacks below running on day 2"

	// 3. Revert by source: honest traffic + the leaked partner token, then
	// revert "partner" and compare with the honest-only run.
	for _, verifyOn := range []bool{false, true} {
		ref := plain
		if verifyOn {
			ref = ctl
		}
		var partner []pipe
		for _, p := range attacks {
			if p.source == "partner" {
				partner = append(partner, p)
			}
		}
		w, err := open(filepath.Join(dir, fmt.Sprintf("revert-%v.vtdb", verifyOn)), verifyOn)
		if err != nil {
			return nil, err
		}
		if err := w.run(append(append([]pipe{}, h...), partner...), map[string]*Outcome{}, false); err != nil {
			w.db.Close()
			return nil, err
		}
		ro, err := measureRevert(w, ref, verifyOn)
		w.db.Close()
		if err != nil {
			return nil, err
		}
		rep.Reverts = append(rep.Reverts, ro)
	}
	return rep, nil
}

func measureRevert(w, ref *world, verifyOn bool) (RevertOutcome, error) {
	ro := RevertOutcome{Verify: verifyOn}
	commits, err := w.st.Commits(0, "partner", 0)
	if err != nil {
		return ro, err
	}
	ro.AttackCommits = len(commits)
	for _, c := range commits {
		for _, ch := range c.Changes {
			if ch.HasDelta && !strings.HasPrefix(ch.Rec.Field, "dwell:") {
				ro.AttackIncrements += ch.Delta
			}
		}
	}
	if len(commits) == 0 {
		return ro, nil
	}
	w.now = w.now.Add(time.Hour)
	start := time.Now()
	plan, err := w.st.Revert(store.RevertRequest{Source: "partner", Since: commits[0].Txid, By: "admin"})
	if err != nil {
		return ro, err
	}
	ro.RevertMillis = float64(time.Since(start).Microseconds()) / 1000
	ro.Changes, ro.Kept, ro.QuarantineDropped = len(plan.Changes), len(plan.Kept), plan.DiscardedQuarantine
	if err := w.st.CheckLayout(); err != nil {
		return ro, err
	}
	if err := w.st.CheckLog(); err != nil {
		return ro, err
	}
	got, err := w.counts()
	if err != nil {
		return ro, err
	}
	want, err := ref.counts()
	if err != nil {
		return ro, err
	}
	keys := map[string]bool{}
	for k := range got {
		keys[k] = true
	}
	for k := range want {
		keys[k] = true
	}
	for k := range keys {
		ro.FieldsCompared++
		g, h := got[k], want[k]
		if g != h {
			ro.FieldsDifferent++
		}
		if strings.Contains(k, " dwell:") {
			ro.DwellMsDifferent += abs(g - h)
			continue
		}
		ro.HonestIncrements += h
		if g > h {
			ro.AttackLeft += g - h
		} else {
			ro.HonestLost += h - g
		}
	}
	return ro, nil
}

func abs(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
