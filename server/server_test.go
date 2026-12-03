package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/store"
)

const (
	siteTok  = "site-token-0123456789"
	adminTok = "admin-token-0123456789"
)

func newServer(t testing.TB, lim Limits) (*Server, *store.Store) {
	t.Helper()
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "srv.vtdb"), &vtdb.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := store.New(db, nil)
	s, err := New(st, map[string]string{siteTok: "site", adminTok: "admin"}, lim)
	if err != nil {
		t.Fatal(err)
	}
	s.SetLogger(t.Logf)
	return s, st
}

func do(t testing.TB, h http.Handler, method, path, tok, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// The exact requests the portfolio's store.ts sends, and the replies it reads.
func TestPortfolioRequests(t *testing.T) {
	s, _ := newServer(t, DefaultLimits)
	cases := []struct{ body, want string }{
		{`[["HINCRBY","vt3:2026-12-02","src:direct",1],["HINCRBY","vt3:2026-12-02","open:cv",1],["EXPIRE","vt3:2026-12-02",34560000]]`,
			`[{"result":1},{"result":1},{"result":1}]`},
		{`[["HLEN","vt3:2026-12-02"]]`, `[{"result":2}]`},
		{`[["SET","vt3:rl:9f2c",0,"EX",60,"NX"],["INCR","vt3:rl:9f2c"]]`, `[{"result":"OK"},{"result":1}]`},
		{`[["SET","vt3:rl:9f2c",0,"EX",60,"NX"],["INCR","vt3:rl:9f2c"]]`, `[{"result":null},{"result":2}]`},
		{`[["HGETALL","vt3:2026-12-01"],["HGETALL","vt3:2026-12-02"]]`, `[{"result":[]},{"result":["open:cv","1","src:direct","1"]}]`},
		{`[["GET","vt3:rl:9f2c"],["TTL","vt3:rl:9f2c"],["PING"],["DEL","vt3:rl:9f2c","nope"],["TTL","vt3:rl:9f2c"]]`,
			`[{"result":"2"},{"result":60},{"result":"PONG"},{"result":1},{"result":-2}]`},
		{`[["INCR","vt3:2026-12-02"],["hincrby","x","f","1.5"],["NOPE"]]`,
			`[{"error":"WRONGTYPE Operation against a key holding the wrong kind of value"},{"error":"ERR value is not an integer or out of range"},{"error":"ERR unknown command 'NOPE', with args beginning with: "}]`},
		{`[]`, `[]`},
	}
	for _, c := range cases {
		code, got := do(t, s, "POST", "/pipeline", siteTok, c.body)
		if code != 200 || strings.TrimSpace(got) != c.want {
			t.Fatalf("%s\n got %d %s\nwant %s", c.body, code, got, c.want)
		}
	}
}

func TestAuthAndProvenance(t *testing.T) {
	s, st := newServer(t, DefaultLimits)
	body := `[["SET","k","v"]]`
	for _, tok := range []string{"", "wrong-token-0123456789", siteTok + "x", siteTok[:len(siteTok)-1]} {
		if code, got := do(t, s, "POST", "/pipeline", tok, body); code != 401 || !strings.Contains(got, `"Unauthorized"`) {
			t.Fatalf("token %q: %d %s", tok, code, got)
		}
	}
	req := httptest.NewRequest("POST", "/pipeline", strings.NewReader(body))
	req.Header.Set("Authorization", "Basic "+siteTok)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("basic auth accepted: %d", rec.Code)
	}
	req.Header.Set("Authorization", "bearer "+siteTok) // scheme is case-insensitive
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("lower-case bearer: %d", rec.Code)
	}
	do(t, s, "POST", "/pipeline", adminTok, `[["HINCRBY","h","f",1]]`)
	srcs := map[string]string{}
	_ = st.Records(func(r store.Record) bool {
		if r.Kind == 's' || r.Kind == 'h' || r.Kind == 'm' {
			srcs[string(r.Kind)+":"+r.Key] = r.Stamp.Source
		}
		return true
	})
	want := map[string]string{"s:k": "site", "m:k": "site", "h:h": "admin", "m:h": "admin"}
	if !reflect.DeepEqual(srcs, want) {
		t.Fatalf("sources %v", srcs)
	}
}

func TestRequestErrors(t *testing.T) {
	lim := Limits{MaxBody: 200, MaxCommands: 3, MaxArgs: 4, MaxArgBytes: 10}
	s, _ := newServer(t, lim)
	cases := []struct {
		method, path, body string
		code               int
		has                string
	}{
		{"GET", "/pipeline", "", 405, "method"},
		{"POST", "/nope", "", 404, "not found"},
		{"GET", "/healthz", "", 200, "ok"},
		{"POST", "/pipeline", `[["SET","k","` + strings.Repeat("v", 300) + `"]]`, 413, "larger than 200"},
		{"POST", "/pipeline", `{"cmd":"PING"}`, 400, "JSON array"},
		{"POST", "/pipeline", `["PING"]`, 400, "must be an array"},
		{"POST", "/pipeline", `[[]]`, 400, "empty"},
		{"POST", "/pipeline", `[["PING"]] x`, 400, "trailing"},
		{"POST", "/pipeline", `[["PING"]][]`, 400, "trailing"},
		{"POST", "/pipeline", `[["PING"],]`, 400, "invalid JSON"},
		{"POST", "/pipeline", `[["SET","k",null]]`, 400, "strings or numbers"},
		{"POST", "/pipeline", `[["SET","k",true]]`, 400, "strings or numbers"},
		{"POST", "/pipeline", `[["SET","k",["v"]]]`, 400, "strings or numbers"},
		{"POST", "/pipeline", `[["SET","k",1e999]]`, 400, "out of range"},
		{"POST", "/pipeline", `[["PING"],["PING"],["PING"],["PING"]]`, 400, "more than 3 commands"},
		{"POST", "/pipeline", `[["DEL","a","b","c","d"]]`, 400, "more than 4 arguments"},
		{"POST", "/pipeline", `[["GET","12345678901"]]`, 400, "longer than 10 bytes"},
		{"POST", "/pipeline", ``, 400, "JSON array"},
		{"POST", "/pipeline", `null`, 400, "JSON array"},
	}
	for _, c := range cases {
		code, got := do(t, s, c.method, c.path, siteTok, c.body)
		if code != c.code || !strings.Contains(got, c.has) {
			t.Fatalf("%s %s %q: %d %s", c.method, c.path, c.body, code, got)
		}
		if c.code != 200 && !json.Valid([]byte(got)) {
			t.Fatalf("error body is not JSON: %s", got)
		}
	}
}

func TestNumberArgs(t *testing.T) {
	cases := map[string]string{
		"0": "0", "-0": "0", "42": "42", "-7": "-7", "9223372036854775807": "9223372036854775807",
		"99999999999999999999": "99999999999999999999", "1.5": "1.5", "1.0": "1", "1e3": "1000", "-2.5e-3": "-0.0025",
		"1e21": "1e+21", "1.5e-7": "1.5e-7", "1e-7": "1e-7", "1e-6": "0.000001", "1.5e-6": "0.0000015", "123456789012345680000": "123456789012345680000",
		"0.1": "0.1", "-0.0": "0", "5e-324": "5e-324",
	}
	for in, want := range cases {
		got, err := numberArg(json.Number(in))
		if err != nil || got != want {
			t.Errorf("%s -> %q %v, want %q", in, got, err, want)
		}
	}
}

// One pipeline is one commit, and read-only pipelines commit nothing.
func TestPipelineIsOneCommit(t *testing.T) {
	s, st := newServer(t, DefaultLimits)
	txid := func() (id uint64) {
		_ = st.DB().View(func(tx *vtdb.Tx) error { id = tx.Txid(); return nil })
		return
	}
	do(t, s, "POST", "/pipeline", siteTok, `[["HINCRBY","h","a",1],["HINCRBY","h","b",1],["SET","s","1"],["INCR","s"],["EXPIRE","h",60]]`)
	if id := txid(); id != 1 {
		t.Fatalf("5 writes made %d commits", id)
	}
	do(t, s, "POST", "/pipeline", siteTok, `[["HGETALL","h"],["GET","s"],["TTL","h"],["PING"]]`)
	if id := txid(); id != 1 {
		t.Fatalf("read-only pipeline committed (txid %d)", id)
	}
}

// Readers never see half a pipeline: a and b are always incremented together.
func TestPipelineIsolation(t *testing.T) {
	s, _ := newServer(t, DefaultLimits)
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 300; i++ {
			do(t, s, "POST", "/pipeline", siteTok, `[["HINCRBY","h","a",1],["HINCRBY","h","b",1]]`)
		}
		close(stop)
	}()
	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_, body := do(t, s, "POST", "/pipeline", siteTok, `[["HGETALL","h"]]`)
				var out []struct{ Result []string }
				if err := json.Unmarshal([]byte(body), &out); err != nil {
					t.Error(err)
					return
				}
				f := out[0].Result
				if len(f) != 0 && (len(f) != 4 || f[1] != f[3]) {
					t.Errorf("torn read: %v", f)
					return
				}
			}
		}()
	}
	wg.Wait()
	_, body := do(t, s, "POST", "/pipeline", siteTok, `[["HGETALL","h"]]`)
	if !strings.Contains(body, `["a","300","b","300"]`) {
		t.Fatalf("final %s", body)
	}
}

func TestParseTokens(t *testing.T) {
	got, err := ParseTokens(" " + siteTok + "=site, " + adminTok + "=admin ,")
	if err != nil || !reflect.DeepEqual(got, map[string]string{siteTok: "site", adminTok: "admin"}) {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range []string{"", "short=site", siteTok + "=Site", siteTok, siteTok + "=a," + siteTok + "=b"} {
		if _, err := ParseTokens(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// A storage failure answers 500 and commits nothing.
func TestStorageFailure(t *testing.T) {
	s, st := newServer(t, DefaultLimits)
	do(t, s, "POST", "/pipeline", siteTok, `[["SET","k","v"]]`)
	if err := st.DB().Close(); err != nil {
		t.Fatal(err)
	}
	code, body := do(t, s, "POST", "/pipeline", siteTok, `[["SET","k","w"]]`)
	if code != 500 || !strings.Contains(body, "nothing was committed") {
		t.Fatalf("%d %s", code, body)
	}
	if _, err := st.Exec("site", [][]string{{"PING"}}); !errors.Is(err, vtdb.ErrClosed) {
		t.Fatalf("exec after close: %v", err)
	}
}

func BenchmarkPortfolioIncrement(b *testing.B) {
	s, _ := newServer(b, DefaultLimits)
	var body bytes.Buffer
	for i := 0; i < b.N; i++ {
		body.Reset()
		fmt.Fprintf(&body, `[["HINCRBY","vt3:day","f%d",1],["HINCRBY","vt3:day","src:x",1],["EXPIRE","vt3:day",34560000]]`, i%50)
		if code, _ := do(b, s, "POST", "/pipeline", siteTok, body.String()); code != 200 {
			b.Fatal(code)
		}
	}
}
