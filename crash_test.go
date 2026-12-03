package vtdb

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// The child process: keep committing until killed. Commit c writes item c,
// deletes item c-100 (so pages are freed and reused), and sets n = c+1, all
// in one transaction. After each commit returns it prints "ok c".
func crashChild(path string) {
	db, err := Open(path, &Options{PageSize: 512})
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(2)
	}
	out := bufio.NewWriter(os.Stdout)
	for {
		var c int
		err := db.Update(func(tx *Tx) error {
			v, ok, err := tx.Get([]byte("n"))
			if err != nil {
				return err
			}
			if ok {
				c, _ = strconv.Atoi(string(v))
			}
			if err := tx.Put(itemKey(c), itemVal(c)); err != nil {
				return err
			}
			if c >= 100 {
				if _, err := tx.Delete(itemKey(c - 100)); err != nil {
					return err
				}
			}
			// Retain a snapshot every 50 commits and keep only the last 3,
			// so crashes also land in commits that change the snapshot list.
			if c%50 == 0 {
				if err := tx.RetainBase(time.Now()); err != nil {
					return err
				}
				snaps, err := tx.Snapshots()
				if err != nil {
					return err
				}
				if len(snaps) > 3 {
					if _, err := tx.Release(snaps[0].Txid); err != nil {
						return err
					}
				}
			}
			return tx.Put([]byte("n"), []byte(strconv.Itoa(c+1)))
		})
		if err != nil {
			fmt.Println("commit:", err)
			os.Exit(3)
		}
		fmt.Fprintf(out, "ok %d\n", c)
		out.Flush()
	}
}

func itemKey(i int) []byte { return []byte(fmt.Sprintf("item%08d", i)) }
func itemVal(i int) []byte {
	return []byte(fmt.Sprintf("value-%d-%s", i, string(make([]byte, i%120))))
}

func TestMain(m *testing.M) {
	if p := os.Getenv("VTDB_CRASH_CHILD"); p != "" {
		crashChild(p)
		return
	}
	os.Exit(m.Run())
}

// TestCrashRecovery kills the writer with SIGKILL at random moments and
// checks, after every kill: the file opens and verifies (every Merkle hash);
// every commit the child reported is there; at most one more commit (the one
// in flight) may have landed; and the data matches exactly what those commits
// wrote. Set VTDB_CRASH_ROUNDS=1000 for the full run.
func TestCrashRecovery(t *testing.T) {
	if testing.Short() {
		t.Skip("crash test spawns processes")
	}
	rounds := 40
	if s := os.Getenv("VTDB_CRASH_ROUNDS"); s != "" {
		rounds, _ = strconv.Atoi(s)
	}
	path := filepath.Join(t.TempDir(), "crash.vtdb")
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	acked := -1
	for round := 0; round < rounds; round++ {
		cmd := exec.Command(os.Args[0], "-test.run=^$")
		cmd.Env = append(os.Environ(), "VTDB_CRASH_CHILD="+path)
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		lines := make(chan string, 1024)
		go func() {
			s := bufio.NewScanner(stdout)
			for s.Scan() {
				lines <- s.Text()
			}
			close(lines)
		}()
		timer := time.After(time.Duration(2+r.Intn(40)) * time.Millisecond)
	read:
		for {
			select {
			case l, ok := <-lines:
				if !ok {
					break read
				}
				var c int
				if _, err := fmt.Sscanf(l, "ok %d", &c); err != nil {
					t.Fatalf("child said: %s", l)
				}
				acked = c
			case <-timer:
				_ = cmd.Process.Kill() // SIGKILL: no deferred code, no flush, mid-write
				break read
			}
		}
		_ = cmd.Wait()
		for l := range lines {
			var c int
			if _, err := fmt.Sscanf(l, "ok %d", &c); err == nil {
				acked = c
			}
		}

		// Same page size as the child: if it was killed before creating the
		// file, this open creates it, and the next child must accept it.
		db, err := Open(path, &Options{PageSize: 512})
		if err != nil {
			t.Fatalf("round %d: reopen after kill: %v", round, err)
		}
		if _, err := db.Check(); err != nil {
			t.Fatalf("round %d: check: %v", round, err)
		}
		var n int
		err = db.View(func(tx *Tx) error {
			v, ok, err := tx.Get([]byte("n"))
			if err != nil || !ok {
				if acked >= 0 {
					return fmt.Errorf("counter missing after %d acked commits (%v)", acked+1, err)
				}
				return nil
			}
			n, _ = strconv.Atoi(string(v))
			if n < acked+1 || n > acked+2 {
				return fmt.Errorf("counter %d, but %d commits were acknowledged (at most one more may land)", n, acked+1)
			}
			count := 0
			if err := tx.ScanPrefix([]byte("item"), func(k, v []byte) bool { count++; return true }); err != nil {
				return err
			}
			if want := min(n, 100); count != want {
				return fmt.Errorf("%d items, want %d", count, want)
			}
			for i := max(0, n-100); i < n; i++ {
				v, ok, err := tx.Get(itemKey(i))
				if err != nil || !ok || string(v) != string(itemVal(i)) {
					return fmt.Errorf("item %d wrong or missing (%v)", i, err)
				}
			}
			return nil
		})
		db.Close()
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		acked = n - 1
	}
	t.Logf("%d kills survived; %d commits in the file", rounds, acked+1)
}
