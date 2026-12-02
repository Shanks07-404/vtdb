package vtdb

import (
	"os"
	"path/filepath"
	"testing"
)

// Opening an arbitrary file must return an error or a verified database,
// never panic or hang.
func FuzzOpen(f *testing.F) {
	dir := f.TempDir()
	seed := filepath.Join(dir, "seed.vtdb")
	db, _ := Open(seed, &Options{PageSize: 256, NoSync: true})
	_ = db.Update(func(tx *Tx) error {
		for _, k := range []string{"a", "b", "c", "d", "e", "f", "g"} {
			_ = tx.Put([]byte(k), []byte("some value for "+k))
		}
		return nil
	})
	db.Close()
	b, _ := os.ReadFile(seed)
	f.Add(b)
	f.Add([]byte{})
	f.Add(make([]byte, 600))
	work := filepath.Join(dir, "work")
	_ = os.Mkdir(work, 0o755)
	f.Fuzz(func(t *testing.T, data []byte) {
		tmp, err := os.CreateTemp(work, "f*.vtdb")
		if err != nil {
			t.Fatal(err)
		}
		p := tmp.Name()
		defer os.Remove(p)
		_, err = tmp.Write(data)
		tmp.Close()
		if err != nil {
			t.Fatal(err)
		}
		db, err := Open(p, &Options{NoSync: true})
		if err != nil {
			return
		}
		defer db.Close()
		if _, err := db.Check(); err != nil {
			t.Fatalf("opened but failed check: %v", err)
		}
		_ = db.View(func(tx *Tx) error { return tx.Scan(nil, nil, func(k, v []byte) bool { return true }) })
	})
}
