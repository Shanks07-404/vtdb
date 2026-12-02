package attest

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/store"
)

// history builds a database over three days of portfolio-like traffic and
// returns the roots a public log would hold (one per day), plus the file.
// edit, if set, changes one write on day 1 (an attacker rebuilding history).
func history(t *testing.T, dir string, key ed25519.PrivateKey, edit bool, save map[int]string) (string, []Signed, Signed) {
	t.Helper()
	path := filepath.Join(dir, "h.vtdb")
	clk := &clock{ms: time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC).UnixMilli()}
	db, err := vtdb.Open(path, &vtdb.Options{PageSize: 512, NoSync: true, KeepRecent: -1})
	if err != nil {
		t.Fatal(err)
	}
	s := store.New(db, &store.Options{Now: clk.now})
	for day := 1; day <= 3; day++ {
		clk.ms = time.Date(2026, 12, day, 8, 0, 0, 0, time.UTC).UnixMilli()
		for i := 0; i < 30; i++ {
			n := "1"
			if edit && day == 1 && i == 7 {
				n = "500" // the forged write
			}
			exec(t, s, "site", []string{"HINCRBY", fmt.Sprint("vt3:day", day), fmt.Sprint("src:", i%5), n})
			clk.ms += 60_000
		}
		if p, ok := save[day]; ok {
			db.Close()
			copyFile(t, path, p)
			if db, err = vtdb.Open(path, &vtdb.Options{PageSize: 512, NoSync: true, KeepRecent: -1}); err != nil {
				t.Fatal(err)
			}
			s = store.New(db, &store.Options{Now: clk.now})
		}
	}
	var published []Signed
	for _, sn := range db.Snapshots() {
		published = append(published, Sign(key, Root{Txid: sn.Txid, RootHash: sn.RootHash, Time: sn.Time}))
	}
	var cur Signed
	_ = db.View(func(tx *vtdb.Tx) error {
		cur = Sign(key, Root{Txid: tx.Txid(), RootHash: tx.RootHash(), Time: clk.now()})
		return nil
	})
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return path, published, cur
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	a, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(b, a); err != nil {
		t.Fatal(err)
	}
	b.Close()
}

// roots reports what a database file would serve on /roots.
func roots(t *testing.T, key ed25519.PrivateKey, path string, at time.Time) (Signed, []Signed) {
	t.Helper()
	db, err := vtdb.Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var cur Signed
	_ = db.View(func(tx *vtdb.Tx) error {
		cur = Sign(key, Root{Txid: tx.Txid(), RootHash: tx.RootHash(), Time: at})
		return nil
	})
	var ret []Signed
	for _, sn := range db.Snapshots() {
		if sn.Persisted {
			ret = append(ret, Sign(key, Root{Txid: sn.Txid, RootHash: sn.RootHash, Time: sn.Time}))
		}
	}
	return cur, ret
}

func TestTamperEvidence(t *testing.T) {
	key, _, _ := GenerateKey()
	dir := t.TempDir()
	day2 := filepath.Join(dir, "day2-backup.vtdb")
	path, published, cur := history(t, dir, key, false, map[int]string{2: day2})
	if len(published) != 2 {
		t.Fatalf("expected 2 daily roots, got %d", len(published))
	}
	published = append(published, cur) // the log also has today's latest root
	now := cur.Time.Add(time.Hour)

	t.Run("honest", func(t *testing.T) {
		c, ret := roots(t, key, path, now)
		if missing, err := CheckHistory(published, c, ret); err != nil || len(missing) != 0 {
			t.Fatalf("%v %v", missing, err)
		}
	})
	t.Run("history rebuilt with one value changed", func(t *testing.T) {
		forged, _, _ := history(t, t.TempDir(), key, true, nil)
		c, ret := roots(t, key, forged, now)
		if _, err := CheckHistory(published, c, ret); err == nil {
			t.Fatal("rebuilt history not caught")
		}
	})
	t.Run("rolled back to an older file", func(t *testing.T) {
		c, ret := roots(t, key, day2, now)
		if _, err := CheckHistory(published, c, ret); err == nil || c.Txid >= cur.Txid {
			t.Fatalf("rollback to commit %d not caught: %v", c.Txid, err)
		}
	})
	t.Run("same commit number, different content", func(t *testing.T) {
		_, _, fcur := history(t, t.TempDir(), key, true, nil)
		if fcur.Txid != cur.Txid {
			t.Fatalf("test setup: forged commit %d vs %d", fcur.Txid, cur.Txid)
		}
		if _, err := CheckHistory(published, fcur, nil); err == nil {
			t.Fatal("different root at a published commit number not caught")
		}
	})
	t.Run("write that bypasses the commit log", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "x.vtdb")
		copyFile(t, path, p)
		db, err := vtdb.Open(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		s := store.New(db, nil)
		if err := s.CheckLog(); err != nil {
			t.Fatalf("honest file: %v", err)
		}
		// Overwrite a counter's stored record directly, with a valid header.
		err = db.Update(func(tx *vtdb.Tx) error {
			var k, v []byte
			_ = tx.ScanPrefix([]byte("h|"), func(kk, vv []byte) bool { k, v = append([]byte{}, kk...), append([]byte{}, vv...); return false })
			v[len(v)-1] = '9'
			return tx.Put(k, v)
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.CheckLog(); !errors.Is(err, store.ErrLayout) {
			t.Fatalf("unlogged write not caught: %v", err)
		}
	})
}
