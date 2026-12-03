package store

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
)

// logical returns every live key as "type|expiry|value or sorted fields",
// ignoring who wrote what (stamps differ between an attacked-and-reverted
// store and one that only saw honest traffic).
func logical(t *testing.T, s *Store) map[string]string {
	t.Helper()
	meta := map[string]string{}
	strs := map[string]string{}
	fields := map[string][]string{}
	if err := s.Records(func(r Record) bool {
		switch r.Kind {
		case 'm':
			meta[r.Key] = fmt.Sprintf("%s|%d", TypeName(r.Type), r.Exp)
		case 's':
			strs[r.Key] = string(r.Value)
		case 'h':
			fields[r.Key] = append(fields[r.Key], r.Field+"="+string(r.Value))
		}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for k, m := range meta {
		sort.Strings(fields[k])
		out[k] = m + "|" + strs[k] + strings.Join(fields[k], ",")
	}
	return out
}

func newPair(t *testing.T, ps int) (*Store, *Store, *clock) {
	t.Helper()
	c := &clock{ms: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC).UnixMilli()}
	open := func(name string) *Store {
		db, err := vtdb.Open(filepath.Join(t.TempDir(), name), &vtdb.Options{PageSize: ps, NoSync: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return New(db, &Options{Now: c.now, KeepDays: -1})
	}
	return open("attacked"), open("honest"), c
}

func mustRevert(t *testing.T, s *Store, req RevertRequest) *RevertPlan {
	t.Helper()
	p, err := s.Revert(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
	return p
}

// Counter attacks interleaved with honest traffic (increments, resets with
// SET, deletes, expiries set): after the revert, the store equals one that
// only ever saw the honest traffic. 100% of the attack removed, 100% of
// honest data kept.
func TestRevertCountersEqualsHonestOnly(t *testing.T) {
	exact, skipped := 0, 0
	defer func() {
		t.Logf("%d runs reverted to exactly the honest-only state; %d skipped (an honest EXPIRE hit a key only the attacker had created)", exact, skipped)
		if exact < 40 {
			t.Errorf("only %d exact runs", exact)
		}
	}()
	for seed := int64(1); seed <= 60; seed++ {
		attacked, honest, c := newPair(t, 512)
		r := rand.New(rand.NewSource(seed))
		ckeys := []string{"c1", "c2", "c3"}
		hkeys := []string{"vt3:2026-12-03", "vt3:2026-12-02", "h"}
		fields := []string{"visit", "cv", "src:x", "open:skills"}
		honestCmd := func() []string {
			switch v := r.Intn(30); {
			case v < 3:
				return []string{"SET", ckeys[r.Intn(3)], fmt.Sprint(r.Intn(50))}
			case v < 4:
				return []string{"DEL", append(ckeys, hkeys...)[r.Intn(6)]}
			case v < 6:
				return []string{"EXPIRE", append(ckeys, hkeys...)[r.Intn(6)], fmt.Sprint(1000 + r.Intn(1000))}
			case v < 12:
				return []string{"INCR", ckeys[r.Intn(3)]}
			}
			return []string{"HINCRBY", hkeys[r.Intn(3)], fields[r.Intn(4)], fmt.Sprint(1 + r.Intn(3))}
		}
		attackCmd := func() []string {
			if r.Intn(3) == 0 {
				return []string{"INCR", ckeys[r.Intn(3)]}
			}
			return []string{"HINCRBY", hkeys[r.Intn(3)], fields[r.Intn(4)], fmt.Sprint(1 + r.Intn(500))}
		}
		attackStart := uint64(0)
		diverged := false
		for step := 0; step < 300; step++ {
			c.ms += int64(r.Intn(2000))
			if step > 20 && r.Intn(3) == 0 {
				var cmds [][]string
				for i := 1 + r.Intn(4); i > 0; i-- {
					cmds = append(cmds, attackCmd())
				}
				run(t, attacked, "partner", cmds...)
				if attackStart == 0 {
					attackStart = lastCommit(t, attacked).Txid
				}
				continue
			}
			src := []string{"site", "admin"}[r.Intn(2)]
			var cmds [][]string
			for i := 1 + r.Intn(4); i > 0; i-- {
				cmds = append(cmds, honestCmd())
			}
			a, h := run(t, attacked, src, cmds...), run(t, honest, src, cmds...)
			for i := range a {
				// EXPIRE and DEL answer whether the key existed. If the attack
				// changed that, the honest command did something different
				// than it would have: no revert can know what to undo there.
				name := cmds[i][0]
				if (a[i].Err == "") != (h[i].Err == "") || (name == "EXPIRE" && a[i].Val != h[i].Val) {
					diverged = true
				}
			}
		}
		dry := mustRevert(t, attacked, RevertRequest{Source: "partner", Since: attackStart, By: "admin", DryRun: true})
		before := logical(t, attacked)
		plan := mustRevert(t, attacked, RevertRequest{Source: "partner", Since: attackStart, By: "admin"})
		if !reflect.DeepEqual(dry.Changes, plan.Changes) {
			t.Fatalf("seed %d: dry run differs from the real revert", seed)
		}
		got, want := logical(t, attacked), logical(t, honest)
		if diverged {
			skipped++
			continue
		}
		exact++
		if !reflect.DeepEqual(got, want) {
			for k := range mergeKeys(got, want) {
				if got[k] != want[k] {
					t.Errorf("seed %d key %q:\n reverted %s\n honest   %s\n before   %s", seed, k, got[k], want[k], before[k])
				}
			}
			t.Fatalf("seed %d: plan %+v", seed, plan.Changes)
		}
		if seed == 1 {
			t.Logf("seed 1: %d attack commits undone with %d record changes, %d kept", plan.Commits, len(plan.Changes), len(plan.Kept))
		}
	}
}

func mergeKeys(a, b map[string]string) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

// Plain writes: what the attacker set, deleted or re-timed comes back to
// its earlier state; a value an honest source set afterwards stays.
func TestRevertPlainValues(t *testing.T) {
	s, _ := newTest(t)
	run(t, s, "site", c("SET", "a", "1"), c("SET", "b", "2", "EX", "500"), c("SET", "d", "4"), c("HINCRBY", "h", "f", "7"))
	pre := logical(t, s)
	since := lastCommit(t, s).Txid + 1
	run(t, s, "partner", c("SET", "a", "evil"), c("DEL", "b"), c("EXPIRE", "d", "5"), c("SET", "new", "x"), c("SET", "h", "over a hash"), c("SET", "e", "later"))
	run(t, s, "site", c("SET", "e", "honest"))
	plan := mustRevert(t, s, RevertRequest{Source: "partner", Since: since, By: "admin"})
	got := logical(t, s)
	for _, k := range []string{"a", "b", "d", "h"} {
		if got[k] != pre[k] {
			t.Errorf("%s: %s, want %s", k, got[k], pre[k])
		}
	}
	if _, ok := got["new"]; ok {
		t.Error("key created by the attacker survived")
	}
	if !strings.HasSuffix(got["e"], "|honest") {
		t.Errorf("honest overwrite was reverted: %s", got["e"])
	}
	// Restored values keep their original writer.
	if r := run(t, s, "admin", c("GET", "a")); r[0].Val != "1" {
		t.Fatal(r)
	}
	var who string
	_ = s.Records(func(r Record) bool {
		if r.Kind == 's' && r.Key == "a" {
			who = r.Stamp.Source
		}
		return true
	})
	if who != "site" {
		t.Errorf("restored value stamped %s, want the original writer", who)
	}
	if len(plan.Changes) == 0 {
		t.Fatal("empty plan")
	}
}

// Random mixed traffic from both sides: the revert always leaves a
// consistent store with a consistent log, and every key the honest sources
// didn't touch after the attacker's first write equals the honest-only run.
func TestRevertRandomMixed(t *testing.T) {
	for seed := int64(1); seed <= 25; seed++ {
		attacked, honest, c := newPair(t, 512)
		g := &gen{r: rand.New(rand.NewSource(seed)), lim: attacked.Limits()}
		var since uint64
		attackerTouched := map[string]bool{}
		honestAfter := map[string]bool{}
		keysOf := func(cmd []string) []string {
			switch strings.ToUpper(cmd[0]) {
			case "DEL":
				return cmd[1:]
			case "PING":
				return nil
			}
			if len(cmd) > 1 {
				return []string{cmd[1]}
			}
			return nil
		}
		for step := 0; step < 250; step++ {
			c.ms += int64(g.r.Intn(1500))
			cmds := [][]string{g.cmd(), g.cmd()}
			if step > 30 && g.r.Intn(3) == 0 {
				run(t, attacked, "partner", cmds...)
				if since == 0 {
					since = lastCommit(t, attacked).Txid
				}
				for _, cm := range cmds {
					for _, k := range keysOf(cm) {
						attackerTouched[k] = true
					}
				}
				continue
			}
			run(t, attacked, "site", cmds...)
			run(t, honest, "site", cmds...)
			for _, cm := range cmds {
				for _, k := range keysOf(cm) {
					if attackerTouched[k] {
						honestAfter[k] = true
					}
				}
			}
		}
		if since == 0 {
			continue
		}
		plan := mustRevert(t, attacked, RevertRequest{Source: "partner", Since: since, By: "admin"})
		got, want := logical(t, attacked), logical(t, honest)
		for k := range mergeKeys(got, want) {
			if honestAfter[k] {
				continue // honest commands may have behaved differently on attacked data
			}
			if got[k] != want[k] {
				t.Fatalf("seed %d key %q: reverted %q, honest-only %q\nplan %+v", seed, k, got[k], want[k], plan)
			}
		}
	}
}

func TestRevertDiscardsPendingQuarantine(t *testing.T) {
	_, s, _ := verifiedStore(t, 0)
	run(t, s, "partner", c("SET", "x", "1"))
	run(t, s, "site", c("SET", "y", "1"))
	if q, _ := s.Quarantined(QPending, 0); len(q) != 2 {
		t.Fatalf("setup: %d pending", len(q))
	}
	plan := mustRevert(t, s, RevertRequest{Source: "partner", Since: 1, By: "admin"})
	if plan.DiscardedQuarantine != 1 {
		t.Fatalf("discarded %d", plan.DiscardedQuarantine)
	}
	q, _ := s.Quarantined(QPending, 0)
	if len(q) != 1 || q[0].Source != "site" {
		t.Fatalf("pending after revert: %+v", q)
	}
}
