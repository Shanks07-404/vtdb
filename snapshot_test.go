package vtdb

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

func snapshotContent(t *testing.T, db *DB, txid uint64) (map[string]string, btree.Hash) {
	t.Helper()
	got := map[string]string{}
	var h btree.Hash
	if err := db.ViewAt(txid, func(tx *Tx) error {
		h = tx.RootHash()
		return tx.Scan(nil, nil, func(k, v []byte) bool { got[string(k)] = string(v); return true })
	}); err != nil {
		t.Fatalf("view %d: %v", txid, err)
	}
	return got, h
}

func accounting(t *testing.T, db *DB) Stats {
	t.Helper()
	st, err := db.Check()
	if err != nil {
		t.Fatal(err)
	}
	if uint64(st.TreePages+st.RetainedPages+st.FreePages+2) != st.FilePages {
		t.Fatalf("pages: tree %d + retained %d + free %d + 2 meta != %d", st.TreePages, st.RetainedPages, st.FreePages, st.FilePages)
	}
	return st
}

// Random writes with snapshots retained and released at random, reopening
// now and then. Every retained snapshot must keep exactly its content and
// root hash, every page must be accounted for, and releasing must let the
// file stop growing.
func TestSnapshotModel(t *testing.T) {
	path := tmpPath(t)
	o := &Options{PageSize: 256, NoSync: true, KeepRecent: -1}
	db := openT(t, path, o)
	defer func() { db.Close() }()
	r := rand.New(rand.NewSource(5))
	model := map[string]string{}
	type kept struct {
		content map[string]string
		root    btree.Hash
	}
	retained := map[uint64]kept{}
	var curTxid uint64
	for step := 0; step < 600; step++ {
		err := db.Update(func(tx *Tx) error {
			if r.Intn(12) == 0 {
				base := tx.RootHash() // before RetainBase adds its own record
				if err := tx.RetainBase(time.Now()); err != nil {
					return err
				}
				c := map[string]string{}
				for k, v := range model {
					c[k] = v
				}
				retained[tx.Txid()] = kept{c, base}
			}
			if r.Intn(10) == 0 && len(retained) > 0 {
				for id := range retained {
					if ok, err := tx.Release(id); err != nil || !ok {
						return fmt.Errorf("release %d: %v %v", id, ok, err)
					}
					delete(retained, id)
					break
				}
			}
			for i := 0; i < 1+r.Intn(20); i++ {
				k := fmt.Sprintf("k%04d", r.Intn(300))
				if r.Intn(3) == 0 {
					if _, err := tx.Delete([]byte(k)); err != nil {
						return err
					}
					delete(model, k)
				} else {
					v := fmt.Sprintf("v%d-%s", step, bytes.Repeat([]byte("x"), r.Intn(30)))
					if err := tx.Put([]byte(k), []byte(v)); err != nil {
						return err
					}
					model[k] = v
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = db.View(func(tx *Tx) error { curTxid = tx.Txid(); return nil })
		if step%97 == 96 {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openT(t, path, o)
		}
		if step%25 == 0 || step%97 == 96 {
			st := accounting(t, db)
			if st.Snapshots != len(retained) {
				t.Fatalf("%d snapshots, want %d", st.Snapshots, len(retained))
			}
			for id, k := range retained {
				got, h := snapshotContent(t, db, id)
				if h != k.root || fmt.Sprint(got) != fmt.Sprint(k.content) {
					t.Fatalf("snapshot %d changed", id)
				}
			}
			if got, _ := snapshotContent(t, db, curTxid); fmt.Sprint(got) != fmt.Sprint(model) {
				t.Fatal("current state wrong")
			}
		}
	}
	// Release everything, churn, and the retained pages must come back.
	if err := db.Update(func(tx *Tx) error {
		for id := range retained {
			if _, err := tx.Release(id); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before := accounting(t, db).FilePages
	for i := 0; i < 200; i++ {
		put(t, db, fmt.Sprintf("k%04d", i%300), fmt.Sprint("w", i))
	}
	st := accounting(t, db)
	if st.RetainedPages != 0 || st.FilePages > before {
		t.Fatalf("after release: %d retained pages, file %d -> %d pages", st.RetainedPages, before, st.FilePages)
	}
}

// A reader on a snapshot keeps its pages even if the snapshot is released
// and the writer churns underneath.
func TestReaderOutlivesRelease(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{PageSize: 256, NoSync: true, KeepRecent: -1})
	defer db.Close()
	for i := 0; i < 150; i++ {
		put(t, db, fmt.Sprintf("s%04d", i), "old")
	}
	var snap uint64
	if err := db.Update(func(tx *Tx) error { snap = tx.Txid(); return tx.RetainBase(time.Now()) }); err != nil {
		t.Fatal(err)
	}
	started, finish, done := make(chan struct{}), make(chan struct{}), make(chan error)
	go func() {
		done <- db.ViewAt(snap, func(tx *Tx) error {
			close(started)
			<-finish
			if _, err := tx.tree.Check(); err != nil {
				return err
			}
			n := 0
			err := tx.Scan(nil, nil, func(k, v []byte) bool { n++; return string(v) == "old" })
			if err != nil || n != 150 {
				return fmt.Errorf("snapshot reader saw %d keys (%v)", n, err)
			}
			return nil
		})
	}()
	<-started
	if err := db.Update(func(tx *Tx) error { _, err := tx.Release(snap); return err }); err != nil {
		t.Fatal(err)
	}
	for round := 0; round < 30; round++ {
		for i := 0; i < 150; i++ {
			put(t, db, fmt.Sprintf("s%04d", i), fmt.Sprint("new", round))
		}
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	accounting(t, db)
	if err := db.ViewAt(snap, func(*Tx) error { return nil }); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("released snapshot still viewable: %v", err)
	}
}

func TestRecentCommits(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 256, NoSync: true, KeepRecent: 4})
	for i := 1; i <= 10; i++ {
		put(t, db, "k", fmt.Sprint(i))
	}
	for txid := uint64(1); txid <= 10; txid++ {
		err := db.ViewAt(txid, func(tx *Tx) error {
			v, _, err := tx.Get([]byte("k"))
			if err == nil && string(v) != fmt.Sprint(txid) {
				err = fmt.Errorf("commit %d reads %s", txid, v)
			}
			return err
		})
		if (txid > 6) != (err == nil) {
			t.Fatalf("commit %d: %v", txid, err)
		}
	}
	db.Close()
	db = openT(t, path, nil)
	defer db.Close()
	if err := db.ViewAt(9, func(*Tx) error { return nil }); !errors.Is(err, ErrNoSnapshot) {
		t.Fatalf("recent commits are in memory only: %v", err)
	}
	if s := db.Snapshots(); len(s) != 1 || s[0].Txid != 10 {
		t.Fatalf("after reopen: %+v", s)
	}
}

func TestReservedKeys(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{NoSync: true})
	defer db.Close()
	err := db.Update(func(tx *Tx) error {
		if err := tx.Put([]byte("\x00x"), nil); !errors.Is(err, ErrReservedKey) {
			return fmt.Errorf("put: %v", err)
		}
		if _, err := tx.Delete(snapKey(0)); !errors.Is(err, ErrReservedKey) {
			return fmt.Errorf("delete: %v", err)
		}
		if _, _, err := tx.Get(snapKey(0)); !errors.Is(err, ErrReservedKey) {
			return fmt.Errorf("get: %v", err)
		}
		if err := tx.Put([]byte{1}, []byte("lowest user key")); err != nil {
			return err
		}
		return tx.RetainBase(time.Now())
	})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	_ = db.View(func(tx *Tx) error {
		return tx.Scan(nil, nil, func(k, _ []byte) bool { keys = append(keys, string(k)); return true })
	})
	if len(keys) != 1 || keys[0] != "\x01" {
		t.Fatalf("scan shows %q", keys)
	}
}

// A damaged page that only a retained snapshot uses is still caught at open.
func TestCorruptSnapshotPageRefused(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 256, NoSync: true})
	for i := 0; i < 100; i++ {
		put(t, db, fmt.Sprintf("a%04d", i), "old")
	}
	if err := db.Update(func(tx *Tx) error { return tx.RetainBase(time.Now()) }); err != nil {
		t.Fatal(err)
	}
	var inTree map[uint64]bool
	for i := 0; i < 100; i++ {
		put(t, db, fmt.Sprintf("a%04d", i), "new")
	}
	_ = db.View(func(tx *Tx) error {
		st, _ := tx.tree.Check()
		inTree = st.Pointers
		return nil
	})
	db.mu.Lock()
	var victim uint64
	for p := range db.pinned {
		if !inTree[p] {
			victim = p
			break
		}
	}
	db.mu.Unlock()
	if victim == 0 {
		t.Fatal("no page used only by the snapshot")
	}
	db.Close()
	f, _ := os.OpenFile(path, os.O_RDWR, 0)
	b := make([]byte, 1)
	f.ReadAt(b, int64(victim)*256+20)
	b[0] ^= 0x40
	f.WriteAt(b, int64(victim)*256+20)
	f.Close()
	if _, err := Open(path, nil); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("open with a damaged snapshot page: %v", err)
	}
}

// Proofs work against a retained snapshot's root.
func TestProofAtSnapshot(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{PageSize: 256, NoSync: true})
	defer db.Close()
	for i := 0; i < 200; i++ {
		put(t, db, fmt.Sprintf("p%04d", i), fmt.Sprint(i))
	}
	var snap uint64
	_ = db.Update(func(tx *Tx) error { snap = tx.Txid(); return tx.RetainBase(time.Now()) })
	put(t, db, "p0007", "changed")
	_ = db.ViewAt(snap, func(tx *Tx) error {
		p, err := tx.Prove([]byte("p0007"))
		if err != nil {
			t.Fatal(err)
		}
		v, ok, err := btree.VerifyProof(tx.RootHash(), []byte("p0007"), p)
		if err != nil || !ok || string(v) != "7" {
			t.Fatalf("%s %v %v", v, ok, err)
		}
		return nil
	})
}

// Splicing valid pages from an older copy of the file into the current one
// (each page is well formed on its own) is caught at open.
func TestSplicedOldPagesRefused(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 256, NoSync: true})
	for i := 0; i < 120; i++ {
		put(t, db, fmt.Sprintf("v%04d", i), "first")
	}
	db.Close()
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	db = openT(t, path, &Options{PageSize: 256, NoSync: true})
	for i := 0; i < 120; i++ {
		put(t, db, fmt.Sprintf("v%04d", i), "second")
	}
	var inTree map[uint64]bool
	_ = db.View(func(tx *Tx) error { st, _ := tx.tree.Check(); inTree = st.Pointers; return nil })
	db.Close()
	cur, _ := os.ReadFile(path)
	spliced := 0
	for p := range inTree {
		off := int(p) * 256
		if off+256 > len(old) || bytes.Equal(old[off:off+256], cur[off:off+256]) || old[off] == 0 {
			continue
		}
		mixed := bytes.Clone(cur)
		copy(mixed[off:off+256], old[off:off+256])
		if err := os.WriteFile(path, mixed, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, nil); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("old page %d spliced in: open gave %v", p, err)
		}
		spliced++
	}
	if spliced == 0 {
		t.Fatal("no page to splice")
	}
	t.Logf("%d old pages spliced in one at a time, all refused", spliced)
}
