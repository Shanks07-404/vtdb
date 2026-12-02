package compat

import (
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/server"
	"github.com/Shanks07-404/vtdb/store"
)

func TestNormalize(t *testing.T) {
	a := Result{Val: []any{"b", "2", "a", "1"}}
	b := Result{Val: []string{"a", "1", "b", "2"}}
	if !same([]string{"HGETALL", "k"}, a, b, false) || same([]string{"GET", "k"}, a, b, false) {
		t.Fatal("HGETALL pairs should compare as a map, other arrays in order")
	}
	if !same([]string{"TTL", "k"}, Result{Val: int64(100)}, Result{Val: int64(99)}, true) ||
		same([]string{"TTL", "k"}, Result{Val: int64(100)}, Result{Val: int64(99)}, false) ||
		same([]string{"TTL", "k"}, Result{Val: int64(100)}, Result{Val: int64(98)}, true) ||
		same([]string{"TTL", "k"}, Result{Val: int64(-2)}, Result{Val: int64(-1)}, true) {
		t.Fatal("TTL tolerance is one second, and never for -1/-2")
	}
}

// TestAgainstRedis diffs VT-DB (in-process, over HTTP) against a real Redis
// at $VTDB_REDIS_ADDR. CI starts a Redis 7 service for it.
func TestAgainstRedis(t *testing.T) {
	addr := os.Getenv("VTDB_REDIS_ADDR")
	if addr == "" {
		t.Skip("set VTDB_REDIS_ADDR=host:port to diff against a real Redis")
	}
	rd, err := DialRedis(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "compat.vtdb"), &vtdb.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const tok = "compat-token-0123456789"
	h, err := server.New(store.New(db, nil), map[string]string{tok: "compat"}, server.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	vt := &HTTP{URL: srv.URL, Token: tok}
	prefix := fmt.Sprintf("vtdbcompat:%d:", time.Now().UnixNano())
	steps := Scripted(prefix)
	for seed := int64(1); seed <= 5; seed++ {
		steps = append(steps, Random(prefix, seed, 400)...)
	}
	rep, err := Compare(rd, vt, steps)
	if err != nil {
		t.Fatal(err)
	}
	for i, d := range rep.Diffs {
		if i == 20 {
			t.Errorf("... %d more", len(rep.Diffs)-20)
			break
		}
		t.Error(d)
	}
	t.Logf("%d pipelines, %d commands, %d differences", rep.Pipelines, rep.Commands, len(rep.Diffs))
}

func TestRefusesUnsafeCommands(t *testing.T) {
	r := &Redis{} // never dialled: the check runs before anything is sent
	for _, c := range [][]string{{"FLUSHALL"}, {"flushdb"}, {"CONFIG", "SET", "x", "y"}, {"SHUTDOWN"}, {}} {
		if _, err := r.Run([][]string{c}); err == nil {
			t.Fatalf("%q was not refused", c)
		}
	}
	for _, steps := range [][]Step{Scripted("p:"), Random("p:", 1, 500)} {
		for _, st := range steps {
			for _, c := range st.Cmds {
				if !safe(c) {
					t.Fatalf("generator produced unsafe command %q", c)
				}
			}
		}
	}
}
