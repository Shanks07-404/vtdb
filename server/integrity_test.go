package server

import (
	"crypto/ed25519"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/attest"
	"github.com/Shanks07-404/vtdb/store"
)

func signedServer(t *testing.T, now *time.Time) (*Server, ed25519.PublicKey) {
	t.Helper()
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "i.vtdb"), &vtdb.Options{NoSync: true, KeepRecent: -1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := store.New(db, &store.Options{Now: func() time.Time { return *now }})
	s, err := New(st, map[string]string{siteTok: "site", adminTok: "admin"}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	key, _, _ := attest.GenerateKey()
	s.SetSigner(key)
	s.SetLogger(t.Logf)
	return s, key.Public().(ed25519.PublicKey)
}

func TestIntegrityEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	s, pub := signedServer(t, &now)
	do(t, s, "POST", "/pipeline", siteTok, `[["HINCRBY","vt3:2026-12-02","src:direct",3],["SET","note","hi","EX",100]]`)

	// /root is public and verifies.
	code, body := do(t, s, "GET", "/root", "", "")
	var rj attest.RootJSON
	if code != 200 || json.Unmarshal([]byte(body), &rj) != nil {
		t.Fatalf("/root: %d %s", code, body)
	}
	root, err := rj.FromJSON()
	if err != nil || root.Verify(pub) != nil || root.Txid != 1 || !root.Time.Equal(now) {
		t.Fatalf("/root: %+v %v", root, err)
	}

	// /proof needs a token, returns a bundle that verifies offline.
	if code, _ := do(t, s, "GET", "/proof?key=note", "", ""); code != 401 {
		t.Fatalf("unauthenticated proof: %d", code)
	}
	code, body = do(t, s, "GET", "/proof?key=vt3:2026-12-02&field=src:direct", siteTok, "")
	b, err := attest.DecodeBundle([]byte(body))
	if code != 200 || err != nil {
		t.Fatalf("/proof: %d %v %s", code, err, body)
	}
	if _, facts, err := b.Verify(pub); err != nil || facts.Value != "3" || facts.ValueBy.Source != "site" {
		t.Fatalf("bundle: %+v %v", facts, err)
	}
	for q, want := range map[string]int{"": 400, "?key=a&key=b": 400, "?key=a&txid=x": 400, "?key=a&txid=0": 400, "?key=a&txid=999": 404} {
		if code, _ := do(t, s, "GET", "/proof"+q, siteTok, ""); code != want {
			t.Fatalf("/proof%s: %d, want %d", q, code, want)
		}
	}

	// /commits is for admins.
	if code, _ := do(t, s, "GET", "/commits", siteTok, ""); code != 403 {
		t.Fatalf("site reading the log: %d", code)
	}
	code, body = do(t, s, "GET", "/commits?since=1&source=site", adminTok, "")
	var commits []commitJSON
	if code != 200 || json.Unmarshal([]byte(body), &commits) != nil || len(commits) != 1 {
		t.Fatalf("/commits: %d %s", code, body)
	}
	c := commits[0]
	if c.Source != "site" || len(c.Changes) != 4 || c.Changes[0].Record != "hashField" || *c.Changes[0].Delta != 3 {
		t.Fatalf("commit: %+v", c)
	}
	if code, _ := do(t, s, "GET", "/commits?limit=0", adminTok, ""); code != 400 {
		t.Fatal("limit=0 accepted")
	}
	if code, _ := do(t, s, "POST", "/root", "", ""); code != 405 {
		t.Fatal("POST /root accepted")
	}

	// Next day: yesterday's state is retained, listed in /roots, and provable.
	now = now.Add(24 * time.Hour)
	do(t, s, "POST", "/pipeline", siteTok, `[["HINCRBY","vt3:2026-12-02","src:direct",10]]`)
	code, body = do(t, s, "GET", "/roots", "", "")
	var roots struct {
		Current   attest.RootJSON   `json:"current"`
		Snapshots []attest.RootJSON `json:"snapshots"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &roots) != nil || len(roots.Snapshots) != 1 || roots.Snapshots[0].Txid != 1 {
		t.Fatalf("/roots: %d %s", code, body)
	}
	snap, _ := roots.Snapshots[0].FromJSON()
	if snap.Verify(pub) != nil || snap.RootHash != root.RootHash {
		t.Fatal("retained root differs from the one signed yesterday")
	}
	_, body = do(t, s, "GET", "/proof?key=vt3:2026-12-02&field=src:direct&txid=1", siteTok, "")
	b, _ = attest.DecodeBundle([]byte(body))
	if _, facts, err := b.Verify(pub); err != nil || facts.Value != "3" {
		t.Fatalf("past proof: %+v %v", facts, err)
	}
}

func TestIntegrityWithoutSigner(t *testing.T) {
	s, _ := newServer(t, DefaultLimits)
	if code, body := do(t, s, "GET", "/root", "", ""); code != 501 || !strings.Contains(body, "not configured") {
		t.Fatalf("%d %s", code, body)
	}
}
