package store

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
)

func lastCommit(t *testing.T, s *Store) Commit {
	t.Helper()
	cs, err := s.Commits(0, "", 0)
	if err != nil || len(cs) == 0 {
		t.Fatalf("commits: %v (%d)", err, len(cs))
	}
	return cs[len(cs)-1]
}

func id(r Record) string { return string(r.Kind) + ":" + r.Key + ":" + r.Field }

func TestLogRecordsWhoAndWhat(t *testing.T) {
	s, clk := newTest(t)
	run(t, s, "site", c("SET", "k", "v1"), c("HINCRBY", "h", "f", "5"))
	clk.ms += 1000
	run(t, s, "admin", c("SET", "k", "v2"), c("HINCRBY", "h", "f", "-2"), c("EXPIRE", "h", "60"))
	cm := lastCommit(t, s)
	if cm.Stamp.Source != "admin" || cm.Stamp.Time != clk.ms || len(cm.Changes) != 4 {
		t.Fatalf("commit %+v", cm)
	}
	// SET k: string put + metadata put; previous values were written by site.
	str, meta, field, exp := cm.Changes[0], cm.Changes[1], cm.Changes[2], cm.Changes[3]
	if id(str.Rec) != "s:k:" || str.Kind != ChangePut || !str.HasPrev {
		t.Fatalf("string change %+v", str)
	}
	if st, ok := str.PrevStamp(); !ok || st.Source != "site" {
		t.Fatalf("previous writer %+v", st)
	}
	if meta.Rec.Kind != 'm' || id(field.Rec) != "h:h:f" || !field.HasDelta || field.Delta != -2 {
		t.Fatalf("changes %+v %+v", meta, field)
	}
	if id(exp.Rec) != "m:h:" || exp.HasDelta {
		t.Fatalf("expire change %+v", exp)
	}
	run(t, s, "site", c("DEL", "k", "h"))
	cm = lastCommit(t, s)
	kinds := ""
	for _, ch := range cm.Changes {
		kinds += string(ch.Kind) + string(ch.Rec.Kind)
	}
	if kinds != "dsdmdhdm" {
		t.Fatalf("DEL logged %q", kinds)
	}
	if bySite, _ := s.Commits(0, "site", 0); len(bySite) != 2 {
		t.Fatalf("filter by source: %d commits", len(bySite))
	}
	if since, _ := s.Commits(cm.Txid, "", 0); len(since) != 1 || since[0].Txid != cm.Txid {
		t.Fatal("since filter")
	}
	if lim, _ := s.Commits(0, "", 2); len(lim) != 2 {
		t.Fatal("limit")
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
}

// Expired keys deleted lazily are logged with cause "expiry" inside the
// reader's commit; the sweeper's commits have source system:expiry.
func TestExpiryIsLoggedAsExpiry(t *testing.T) {
	s, clk := newTest(t)
	run(t, s, "site", c("SET", "a", "1", "EX", "1"), c("SET", "b", "1", "EX", "1"))
	clk.ms += 1000
	run(t, s, "admin", c("GET", "a"))
	cm := lastCommit(t, s)
	if cm.Stamp.Source != "admin" || len(cm.Changes) != 2 || cm.Changes[0].Cause != CauseExpiry || cm.Changes[1].Cause != CauseExpiry {
		t.Fatalf("lazy expiry logged as %+v", cm)
	}
	if n, err := s.Sweep(10); err != nil || n != 1 {
		t.Fatalf("sweep %d %v", n, err)
	}
	cm = lastCommit(t, s)
	if cm.Stamp.Source != SourceExpiry || len(cm.Changes) != 2 || cm.Changes[0].Cause != CauseExpiry {
		t.Fatalf("sweep logged as %+v", cm)
	}
	if _, err := s.Exec(SourceExpiry, [][]string{{"PING"}}); err == nil {
		t.Fatal("a client may not use a system: source")
	}
}

func TestReadOnlyPipelineCommitsNothing(t *testing.T) {
	s, _ := newTest(t)
	run(t, s, "site", c("SET", "k", "v"))
	before := lastCommit(t, s).Txid
	run(t, s, "site", c("GET", "k"), c("TTL", "k"), c("HGETALL", "nope"), c("SET", "k", "x", "NX"), c("INCR", "k"))
	if got := lastCommit(t, s).Txid; got != before {
		t.Fatalf("a pipeline that changed nothing committed (txid %d -> %d)", before, got)
	}
}

// A previous value too big to fit in a log entry is logged by hash.
func TestBigPreviousValueIsHashed(t *testing.T) {
	c0 := &clock{ms: 1_700_000_000_000}
	db, s := openStore(t, filepath.Join(t.TempDir(), "b.vtdb"), 512, c0)
	defer db.Close()
	big := strings.Repeat("x", s.Limits().MaxValue)
	run(t, s, "site", c("SET", strings.Repeat("k", s.Limits().MaxKey), big))
	run(t, s, "site", c("SET", strings.Repeat("k", s.Limits().MaxKey), "small"))
	ch := lastCommit(t, s).Changes[0]
	if !ch.HasPrev || ch.Prev != nil {
		t.Fatalf("expected a hashed previous value: %+v", ch.HasPrev)
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
}

// The first changing commit of each UTC day retains the previous state.
func TestDailySnapshots(t *testing.T) {
	c0 := &clock{ms: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).UnixMilli()}
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "d.vtdb"), &vtdb.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := New(db, &Options{Now: c0.now, KeepDays: 2})
	day := func(d int) { c0.ms = time.Date(2026, 12, d, 10, 0, 0, 0, time.UTC).UnixMilli() }
	var ends []uint64 // txid at the end of each day
	for d := 1; d <= 5; d++ {
		day(d)
		run(t, s, "site", c("HINCRBY", "days", "n", "1"))
		run(t, s, "site", c("HINCRBY", "days", "n", "1"))
		run(t, s, "site", c("GET", "nothing")) // reads don't snapshot
		_ = db.View(func(tx *vtdb.Tx) error { ends = append(ends, tx.Txid()); return nil })
	}
	var persisted []vtdb.Snapshot
	for _, sn := range db.Snapshots() {
		if sn.Persisted {
			persisted = append(persisted, sn)
		}
	}
	// Days 2..5 each retained the previous day's end; on day 5, KeepDays=2
	// released the one retained on day 2 (more than two days old).
	if len(persisted) != 3 || persisted[0].Txid != ends[1] || persisted[2].Txid != ends[3] {
		t.Fatalf("persisted %+v, day ends %v", persisted, ends)
	}
	for i, sn := range persisted {
		err := db.ViewAt(sn.Txid, func(tx *vtdb.Tx) error {
			v, _, err := tx.Get(hashKey("days", "n"))
			_, p, _ := decodeRecord(v)
			if want := []string{"4", "6", "8"}[i]; string(p) != want {
				t.Errorf("snapshot %d: n=%s, want %s", sn.Txid, p, want)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
}
