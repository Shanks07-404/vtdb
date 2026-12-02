package vtdb

import (
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
}

// Power loss between "new pages written" and "meta switched": the image
// captured at that instant must open as the previous commit, fully verified.
// Then the same image with the meta write torn at a random length must also
// fall back cleanly.
func TestPowerLossDuringCommit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "p.vtdb")
	db := openT(t, path, &Options{PageSize: 512})
	defer db.Close()
	r := rand.New(rand.NewSource(3))
	for commit := 0; commit < 60; commit++ {
		before := map[string]string{}
		_ = db.View(func(tx *Tx) error {
			return tx.Scan(nil, nil, func(k, v []byte) bool { before[string(k)] = string(v); return true })
		})
		img := filepath.Join(dir, fmt.Sprintf("img%d.vtdb", commit))
		testHookBeforeMeta = func(db *DB) { copyFile(t, db.path, img) }
		err := db.Update(func(tx *Tx) error {
			for i := 0; i < 30; i++ {
				k := []byte(fmt.Sprintf("p%04d", r.Intn(400)))
				if r.Intn(4) == 0 {
					if _, err := tx.Delete(k); err != nil {
						return err
					}
				} else if err := tx.Put(k, []byte(fmt.Sprintf("c%d", commit))); err != nil {
					return err
				}
			}
			return nil
		})
		testHookBeforeMeta = nil
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(img); err != nil {
			continue // nothing changed in this commit
		}
		// The image as captured, and the image plus a torn meta write.
		for _, torn := range []bool{false, true} {
			if torn {
				f, _ := os.OpenFile(img, os.O_RDWR, 0)
				garbage := make([]byte, 1+r.Intn(metaSize))
				r.Read(garbage)
				var slot int64
				_ = db.View(func(tx *Tx) error { slot = int64(tx.Txid() % 2); return nil })
				f.WriteAt(garbage, slot*512)
				f.Close()
			}
			got, err := Open(img, nil)
			if err != nil {
				t.Fatalf("commit %d torn=%v: %v", commit, torn, err)
			}
			if _, err := got.Check(); err != nil {
				t.Fatalf("commit %d torn=%v: %v", commit, torn, err)
			}
			seen := map[string]string{}
			_ = got.View(func(tx *Tx) error {
				return tx.Scan(nil, nil, func(k, v []byte) bool { seen[string(k)] = string(v); return true })
			})
			got.Close()
			if fmt.Sprint(seen) != fmt.Sprint(before) {
				t.Fatalf("commit %d torn=%v: recovered state is not the previous commit", commit, torn)
			}
		}
		os.Remove(img)
	}
}
