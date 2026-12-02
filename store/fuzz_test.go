package store

import (
	"os"
	"reflect"
	"testing"
)

// bytesSrc turns fuzz input into choices; it reads zeros once exhausted.
type bytesSrc struct {
	b []byte
	i int
}

func (s *bytesSrc) next() int {
	if s.i >= len(s.b) {
		return 0
	}
	s.i++
	return int(s.b[s.i-1])
}

func (s *bytesSrc) Intn(n int) int {
	v := s.next()
	if n > 256 {
		v = v<<8 | s.next()
	}
	return v % n
}

// FuzzStoreModel interprets the input as pipelines (commands, clock steps,
// sources, sweeps) and checks every reply and the final on-disk records,
// provenance included, against the reference model.
func FuzzStoreModel(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d"))
	f.Add([]byte("HINCRBY EXPIRE SET INCR TTL DEL with some more bytes to drive the generator further"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file, err := os.CreateTemp(t.TempDir(), "fz")
		if err != nil {
			t.Fatal(err)
		}
		file.Close()
		os.Remove(file.Name())
		c := &clock{ms: 1_700_000_000_000}
		db, s := openStore(t, file.Name(), 512, c)
		defer db.Close()
		m := newModel(s.Limits())
		src := &bytesSrc{b: data}
		g := &gen{r: src, lim: s.Limits()}
		sources := []string{"site", "admin"}
		for p := 0; p < 64 && src.i < len(data); p++ {
			c.ms += int64(src.Intn(3000))
			who := sources[src.Intn(2)]
			cmds := make([][]string, 1+src.Intn(4))
			for i := range cmds {
				cmds[i] = g.cmd()
			}
			got, err := s.Exec(who, cmds)
			if err != nil {
				t.Fatal(err)
			}
			st := Stamp{Source: who, Time: c.ms}
			for i := range cmds {
				if want := m.exec(st, cmds[i]); !reflect.DeepEqual(got[i], want) {
					t.Fatalf("%q: got %#v want %#v", cmds[i], got[i], want)
				}
			}
			if src.Intn(8) == 0 {
				if _, err := s.Sweep(1 << 20); err != nil {
					t.Fatal(err)
				}
				compareState(t, s, m, c.ms, true)
			}
		}
		compareState(t, s, m, c.ms, false)
	})
}
