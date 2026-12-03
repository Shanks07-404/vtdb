package store

import (
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/sitesim"
	"github.com/Shanks07-404/vtdb/verify"
)

func verifiedStore(t *testing.T, maxQ int) (*vtdb.DB, *Store, *clock) {
	t.Helper()
	c := &clock{ms: time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC).UnixMilli()}
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "q.vtdb"), &vtdb.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p := verify.NewPortfolioPolicy(verify.PortfolioConfig{}, "admin", "migration")
	return db, New(db, &Options{Now: c.now, Policy: p, MaxQuarantine: maxQ}), c
}

func TestQuarantineApproveDiscard(t *testing.T) {
	_, s, c := verifiedStore(t, 0)
	today := sitesim.Day(time.UnixMilli(c.ms))
	visit := sitesim.Increment(today, []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:direct", N: 1}, {Name: "dev:desktop", N: 1}})
	if r := run(t, s, "site", visit...); r[0].Err != "" {
		t.Fatalf("honest write: %v", r)
	}
	// A backfill to an old day from the site's token is quarantined; 100
	// increments make it span several chunks.
	var fields []sitesim.Field
	for i := 0; i < 99; i++ {
		fields = append(fields, sitesim.Field{Name: "cmd:nav", N: 1})
	}
	old := sitesim.Increment("2026-10-01", fields)
	r := run(t, s, "site", old...)
	if len(r) != len(old) || !strings.HasPrefix(r[0].Err, "VTDB QUARANTINED q") || !strings.Contains(r[0].Err, "schema: write to 2026-10-01") {
		t.Fatalf("replies %v", r[0])
	}
	if got := run(t, s, "admin", c0("HLEN", "vt3:2026-10-01"))[0].Val; got != int64(0) {
		t.Fatalf("quarantined data visible: HLEN %v", got)
	}
	items, err := s.Quarantined(QPending, 0)
	if err != nil || len(items) != 1 || !reflect.DeepEqual(items[0].Cmds, old) || items[0].Source != "site" || items[0].Action != "quarantine" {
		t.Fatalf("pending %+v %v", items, err)
	}
	id := items[0].ID
	c.ms += 5000
	replies, err := s.Approve(id, "admin")
	if err != nil || len(replies) != 100 || replies[98].Val != int64(99) {
		t.Fatalf("approve: %v %v", err, replies)
	}
	if got := run(t, s, "admin", c0("HGETALL", "vt3:2026-10-01"))[0].Val; !reflect.DeepEqual(got, []string{"cmd:nav", "99"}) {
		t.Fatalf("after approval: %v", got)
	}
	cm := lastCommit(t, s)
	if cm.Stamp.Source != "site" {
		t.Fatalf("approved write logged as %s, want the original source", cm.Stamp.Source)
	}
	items, _ = s.Quarantined("", 0)
	if items[0].Status != QApproved || items[0].DecidedBy != "admin" || items[0].AppliedTxid != cm.Txid {
		t.Fatalf("decided item %+v", items[0])
	}
	if _, err := s.Approve(id, "admin"); !errors.Is(err, ErrNoQuarantine) {
		t.Fatalf("second approval: %v", err)
	}
	// Discard.
	r = run(t, s, "site", sitesim.Increment("2026-09-09", []sitesim.Field{{Name: "cv", N: 1}})...)
	var id2 uint64
	fmt.Sscanf(r[0].Err, "VTDB QUARANTINED q%d", &id2)
	if err := s.Discard(id2, "admin"); err != nil {
		t.Fatal(err)
	}
	if got := run(t, s, "admin", c0("HLEN", "vt3:2026-09-09"))[0].Val; got != int64(0) {
		t.Fatal("discarded data applied")
	}
	// Rejected writes are refused and recorded.
	r = run(t, s, "site", c0("DEL", sitesim.Key(today)))
	if !strings.HasPrefix(r[0].Err, "VTDB REJECTED: protocol: DEL") {
		t.Fatalf("DEL: %v", r)
	}
	if got := run(t, s, "admin", c0("HLEN", sitesim.Key(today)))[0].Val; got != int64(3) {
		t.Fatalf("rejected DEL took effect: %v", got)
	}
	if rej, _ := s.Quarantined(QRejected, 0); len(rej) != 1 {
		t.Fatalf("%d rejected records", len(rej))
	}
	// Exempt sources skip verification.
	if r := run(t, s, "admin", c0("DEL", "vt3:2026-10-01")); r[0].Val != int64(1) {
		t.Fatalf("admin DEL: %v", r)
	}
	if err := s.CheckLayout(); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckLog(); err != nil {
		t.Fatal(err)
	}
}

func c0(a ...string) []string { return a }

func TestQuarantineCap(t *testing.T) {
	db, s, _ := verifiedStore(t, 3)
	bad := sitesim.Increment("2026-01-01", []sitesim.Field{{Name: "cmd:nav", N: 1}})
	for i := 0; i < 3; i++ {
		if r := run(t, s, "site", bad...); !strings.HasPrefix(r[0].Err, "VTDB QUARANTINED") {
			t.Fatalf("%d: %v", i, r[0])
		}
	}
	var txid uint64
	_ = db.View(func(tx *vtdb.Tx) error { txid = tx.Txid(); return nil })
	r := run(t, s, "site", bad...)
	if !strings.HasPrefix(r[0].Err, "VTDB REJECTED") {
		t.Fatalf("over the cap: %v", r[0])
	}
	_ = db.View(func(tx *vtdb.Tx) error {
		if tx.Txid() != txid {
			t.Fatal("a write over the cap still committed")
		}
		return nil
	})
	// The count survives a reopen.
	s2 := New(db, &Options{Policy: s.policy, MaxQuarantine: 3, Now: s.now})
	if r := run(t, s2, "site", bad...); !strings.HasPrefix(r[0].Err, "VTDB REJECTED") {
		t.Fatalf("after reopen: %v", r[0])
	}
}

// Regression: commits that only store a quarantine record have no log
// header; the daily-snapshot rule read their time as "long ago" and took a
// snapshot on the next commit, every time (thousands a day under a flood).
func TestQuarantineDoesNotMultiplySnapshots(t *testing.T) {
	db, s, c := verifiedStore(t, 0)
	day := time.UnixMilli(c.ms)
	for d := 0; d < 3; d++ {
		c.ms = day.Add(time.Duration(d) * 24 * time.Hour).UnixMilli()
		for i := 0; i < 50; i++ {
			c.ms += 60_000
			today := sitesim.Day(time.UnixMilli(c.ms))
			run(t, s, "site", sitesim.Increment(today, []sitesim.Field{{Name: "cmd:who", N: 1}})...)
			run(t, s, "site", sitesim.Increment("2020-01-01", []sitesim.Field{{Name: "cmd:who", N: 1}})...) // quarantined
		}
	}
	n := 0
	for _, sn := range db.Snapshots() {
		if sn.Persisted {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d daily snapshots over 3 days, want 2", n)
	}
}
