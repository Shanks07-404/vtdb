package vtdb

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
)

func openT(t *testing.T, path string, o *Options) *DB {
	t.Helper()
	db, err := Open(path, o)
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func tmpPath(t *testing.T) string { return filepath.Join(t.TempDir(), "test.vtdb") }

func put(t *testing.T, db *DB, kv ...string) {
	t.Helper()
	if err := db.Update(func(tx *Tx) error {
		for i := 0; i < len(kv); i += 2 {
			if err := tx.Put([]byte(kv[i]), []byte(kv[i+1])); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, db *DB, k string) (string, bool) {
	t.Helper()
	var v []byte
	var ok bool
	if err := db.View(func(tx *Tx) (err error) { v, ok, err = tx.Get([]byte(k)); return }); err != nil {
		t.Fatal(err)
	}
	return string(v), ok
}

func TestPersistAndReopen(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, nil)
	put(t, db, "alpha", "1", "beta", "2")
	var root [32]byte
	_ = db.View(func(tx *Tx) error { root = tx.RootHash(); return nil })
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openT(t, path, nil)
	defer db.Close()
	if v, ok := get(t, db, "beta"); !ok || v != "2" {
		t.Fatalf("after reopen: %q %v", v, ok)
	}
	_ = db.View(func(tx *Tx) error {
		if tx.RootHash() != root || tx.Txid() != 1 {
			t.Fatalf("root/txid changed across reopen: txid=%d", tx.Txid())
		}
		return nil
	})
}

// TestModel runs random batches against the database and a map, rolling
// some back and reopening the file now and then, verifying everything.
func TestModel(t *testing.T) {
	path := tmpPath(t)
	o := &Options{PageSize: 512, NoSync: true}
	db := openT(t, path, o)
	defer func() { db.Close() }()
	r := rand.New(rand.NewSource(7))
	model := map[string]string{}
	errBoom := errors.New("boom")
	for batch := 0; batch < 400; batch++ {
		next := map[string]string{}
		for k, v := range model {
			next[k] = v
		}
		rollback := r.Intn(8) == 0
		err := db.Update(func(tx *Tx) error {
			for i := 0; i < 1+r.Intn(40); i++ {
				k := fmt.Sprintf("key%05d", r.Intn(3000))
				if r.Intn(3) == 0 {
					if _, err := tx.Delete([]byte(k)); err != nil {
						return err
					}
					delete(next, k)
				} else {
					v := fmt.Sprintf("v%d-%s", batch, bytes.Repeat([]byte("x"), r.Intn(60)))
					if err := tx.Put([]byte(k), []byte(v)); err != nil {
						return err
					}
					next[k] = v
				}
			}
			if rollback {
				return errBoom
			}
			return nil
		})
		if rollback {
			if !errors.Is(err, errBoom) {
				t.Fatalf("rollback: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		} else {
			model = next
		}
		if batch%40 == 39 {
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			db = openT(t, path, o)
		}
		if batch%20 == 0 || batch%40 == 39 {
			compare(t, db, model)
		}
	}
	compare(t, db, model)
}

func compare(t *testing.T, db *DB, model map[string]string) {
	t.Helper()
	st, err := db.Check()
	if err != nil {
		t.Fatal(err)
	}
	if st.Keys != len(model) {
		t.Fatalf("db has %d keys, model %d", st.Keys, len(model))
	}
	if uint64(st.TreePages+st.FreePages+2) != st.FilePages {
		t.Fatalf("page accounting: tree %d + free %d + 2 meta != %d", st.TreePages, st.FreePages, st.FilePages)
	}
	keys := make([]string, 0, len(model))
	for k := range model {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	i := 0
	_ = db.View(func(tx *Tx) error {
		return tx.Scan(nil, nil, func(k, v []byte) bool {
			if string(k) != keys[i] || string(v) != model[keys[i]] {
				t.Fatalf("mismatch at %s", k)
			}
			i++
			return true
		})
	})
	if i != len(keys) {
		t.Fatalf("scan saw %d of %d", i, len(keys))
	}
}

// A reader keeps seeing its snapshot while the writer churns, and the pages
// it can see are never reused under it.
func TestSnapshotIsolation(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{PageSize: 256, NoSync: true})
	defer db.Close()
	for i := 0; i < 200; i++ {
		put(t, db, fmt.Sprintf("s%04d", i), "old")
	}
	started, finish, done := make(chan struct{}), make(chan struct{}), make(chan error)
	go func() {
		done <- db.View(func(tx *Tx) error {
			close(started)
			<-finish
			n := 0
			if _, err := tx.tree.Check(); err != nil {
				return fmt.Errorf("snapshot damaged: %w", err)
			}
			err := tx.Scan(nil, nil, func(k, v []byte) bool {
				if string(v) != "old" {
					return false
				}
				n++
				return true
			})
			if err != nil || n != 200 {
				return fmt.Errorf("snapshot saw %d old keys (%v)", n, err)
			}
			return nil
		})
	}()
	<-started
	for round := 0; round < 50; round++ {
		if err := db.Update(func(tx *Tx) error {
			for i := 0; i < 200; i++ {
				if err := tx.Put([]byte(fmt.Sprintf("s%04d", i)), []byte(fmt.Sprintf("new%d", round))); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	close(finish)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if v, _ := get(t, db, "s0007"); v != "new49" {
		t.Fatalf("latest value %q", v)
	}
}

func TestFreePagesAreReused(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{PageSize: 512, NoSync: true})
	defer db.Close()
	val := bytes.Repeat([]byte("v"), 100)
	var sizes []uint64
	for round := 0; round < 300; round++ {
		if err := db.Update(func(tx *Tx) error {
			for i := 0; i < 50; i++ {
				if err := tx.Put([]byte(fmt.Sprintf("r%03d", i)), append(val, byte(round))); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		st, _ := db.Check()
		sizes = append(sizes, st.FilePages)
	}
	if sizes[len(sizes)-1] > sizes[10]*2 {
		t.Fatalf("file keeps growing under churn: %d pages after 10 rounds, %d after 300", sizes[10], sizes[len(sizes)-1])
	}
}

func TestNoopCommit(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{NoSync: true})
	defer db.Close()
	if err := db.Update(func(tx *Tx) error {
		if err := tx.Put([]byte("x"), []byte("1")); err != nil {
			return err
		}
		_, err := tx.Delete([]byte("x"))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	st, err := db.Check()
	if err != nil || st.Txid != 0 || st.FreePages != 0 {
		t.Fatalf("no-op commit changed state: %+v %v", st, err)
	}
	put(t, db, "y", "2")
	if _, err := db.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestPanicAndErrorRollBack(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{NoSync: true})
	defer db.Close()
	put(t, db, "keep", "1")
	func() {
		defer func() { _ = recover() }()
		_ = db.Update(func(tx *Tx) error {
			_ = tx.Put([]byte("keep"), []byte("2"))
			panic("oops")
		})
	}()
	if v, _ := get(t, db, "keep"); v != "1" {
		t.Fatalf("panic leaked a write: %q", v)
	}
	var stale *Tx
	_ = db.View(func(tx *Tx) error { stale = tx; return nil })
	if _, _, err := stale.Get([]byte("keep")); !errors.Is(err, ErrTxDone) {
		t.Fatal("using a finished transaction should fail")
	}
	if err := db.View(func(tx *Tx) error { return tx.Put([]byte("a"), nil) }); !errors.Is(err, ErrReadOnly) {
		t.Fatal("write in a read transaction should fail")
	}
}

func corruptAndOpen(t *testing.T, mutate func(f *os.File, ps int64)) error {
	t.Helper()
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 512})
	for i := 0; i < 300; i++ {
		put(t, db, fmt.Sprintf("c%04d", i), "value")
	}
	db.Close()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	mutate(f, 512)
	f.Close()
	db, err = Open(path, nil)
	if err == nil {
		db.Close()
	}
	return err
}

func TestCorruptPageRefusedAtOpen(t *testing.T) {
	err := corruptAndOpen(t, func(f *os.File, ps int64) {
		b := make([]byte, 1)
		f.ReadAt(b, 5*ps+20)
		b[0] ^= 0x40
		f.WriteAt(b, 5*ps+20)
	})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func TestTornMetaFallsBackToPreviousCommit(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 512})
	put(t, db, "a", "first")
	put(t, db, "a", "second") // txid 2, written to slot 0
	db.Close()
	f, _ := os.OpenFile(path, os.O_RDWR, 0)
	f.WriteAt([]byte{0xde, 0xad}, 30) // tear the newest meta (slot 0)
	f.Close()
	db = openT(t, path, nil) // no page size given: it must be found from slot 1
	defer db.Close()
	if v, _ := get(t, db, "a"); v != "first" {
		t.Fatalf("expected the previous commit, got %q", v)
	}
	if _, err := db.Check(); err != nil {
		t.Fatal(err)
	}
	put(t, db, "a", "third")
	if v, _ := get(t, db, "a"); v != "third" {
		t.Fatal("cannot write after recovering")
	}
}

func TestBothMetasCorrupt(t *testing.T) {
	err := corruptAndOpen(t, func(f *os.File, ps int64) {
		f.WriteAt([]byte("garbage!"), 0)
		f.WriteAt([]byte("garbage!"), ps)
	})
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("want ErrCorrupt, got %v", err)
	}
}

func TestSecondOpenIsRefused(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, nil)
	defer db.Close()
	if db2, err := Open(path, nil); err == nil {
		db2.Close()
		t.Fatal("second open of the same file should fail")
	}
}

func TestConcurrentReadersAndWriter(t *testing.T) {
	db := openT(t, tmpPath(t), &Options{PageSize: 512, NoSync: true})
	defer db.Close()
	put(t, db, "n", "0")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := db.View(func(tx *Tx) error {
					// Every snapshot must be internally consistent: n says how many keys exist.
					v, _, err := tx.Get([]byte("n"))
					if err != nil {
						return err
					}
					var n int
					fmt.Sscan(string(v), &n)
					count := 0
					if err := tx.ScanPrefix([]byte("item"), func(k, v []byte) bool { count++; return true }); err != nil {
						return err
					}
					if count != n {
						return fmt.Errorf("snapshot inconsistent: n=%d but %d items", n, count)
					}
					return nil
				})
				if err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	for i := 1; i <= 300; i++ {
		put(t, db, fmt.Sprintf("item%04d", i), "x", "n", fmt.Sprint(i))
	}
	close(stop)
	wg.Wait()
}

func BenchmarkPut(b *testing.B) {
	db, _ := Open(filepath.Join(b.TempDir(), "b.vtdb"), &Options{NoSync: true})
	defer db.Close()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = db.Update(func(tx *Tx) error { return tx.Put([]byte(fmt.Sprintf("k%09d", i)), []byte("value-value-value")) })
	}
}

func BenchmarkGet(b *testing.B) {
	db, _ := Open(filepath.Join(b.TempDir(), "b.vtdb"), &Options{NoSync: true})
	defer db.Close()
	_ = db.Update(func(tx *Tx) error {
		for i := 0; i < 100000; i++ {
			_ = tx.Put([]byte(fmt.Sprintf("k%09d", i)), []byte("value-value-value"))
		}
		return nil
	})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = db.View(func(tx *Tx) error { _, _, err := tx.Get([]byte(fmt.Sprintf("k%09d", i%100000))); return err })
	}
}

// Regression (found by the week-3 store model test): pages allocated past
// the end of the file and freed again in the same transaction were never
// written but were still counted in the page count, so the next open
// refused the file as truncated.
func TestFreedTailPagesNotCounted(t *testing.T) {
	path := tmpPath(t)
	db := openT(t, path, &Options{PageSize: 256, NoSync: true})
	put(t, db, "a", "1")
	if err := db.Update(func(tx *Tx) error {
		for i := 0; i < 60; i++ {
			if err := tx.Put([]byte(fmt.Sprintf("k%03d", i)), bytes.Repeat([]byte("x"), 20)); err != nil {
				return err
			}
		}
		for i := 0; i < 60; i++ {
			if _, err := tx.Delete([]byte(fmt.Sprintf("k%03d", i))); err != nil {
				return err
			}
		}
		return tx.Put([]byte("b"), []byte("2"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db = openT(t, path, nil)
	defer db.Close()
	if v, ok := get(t, db, "b"); !ok || v != "2" {
		t.Fatalf("after reopen: %q %v", v, ok)
	}
	st, err := db.Check()
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Size() < int64(st.FilePages)*256 {
		t.Fatalf("file %d bytes < %d pages", fi.Size(), st.FilePages)
	}
	put(t, db, "c", "3") // freed holes are reusable
	if _, err := db.Check(); err != nil {
		t.Fatal(err)
	}
}
