package server

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/sitesim"
	"github.com/Shanks07-404/vtdb/store"
	"github.com/Shanks07-404/vtdb/verify"
)

const partnerTok = "partner-token-0123456789"

func verifiedServer(t *testing.T, now *time.Time) *Server {
	t.Helper()
	db, err := vtdb.Open(filepath.Join(t.TempDir(), "v.vtdb"), &vtdb.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st := store.New(db, &store.Options{Now: func() time.Time { return *now }, Policy: verify.NewPortfolioPolicy(verify.PortfolioConfig{}, "admin")})
	s, err := New(st, map[string]string{siteTok: "site", adminTok: "admin", partnerTok: "partner"}, DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	s.SetLogger(t.Logf)
	return s
}

func pipelineJSON(cmds [][]string) string {
	b, _ := json.Marshal(cmds)
	return string(b)
}

func TestAdminEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	s := verifiedServer(t, &now)
	day := sitesim.Day(now)
	visit := sitesim.Increment(day, []sitesim.Field{{Name: "visit", N: 1}, {Name: "src:linkedin", N: 1}, {Name: "dev:touch", N: 1}})
	if code, body := do(t, s, "POST", "/pipeline", siteTok, pipelineJSON(visit)); code != 200 || strings.Contains(body, "error") {
		t.Fatalf("honest: %d %s", code, body)
	}
	// Quarantined: still HTTP 200 (the site's client ignores per-command errors).
	code, body := do(t, s, "POST", "/pipeline", siteTok, pipelineJSON(sitesim.Increment("2026-01-01", []sitesim.Field{{Name: "cv", N: 1}})))
	if code != 200 || !strings.Contains(body, "VTDB QUARANTINED q") {
		t.Fatalf("quarantine: %d %s", code, body)
	}
	if code, _ := do(t, s, "GET", "/quarantine", siteTok, ""); code != 403 {
		t.Fatalf("site reading the quarantine: %d", code)
	}
	code, body = do(t, s, "GET", "/quarantine?status=pending", adminTok, "")
	var items []store.QItem
	if code != 200 || json.Unmarshal([]byte(body), &items) != nil || len(items) != 1 {
		t.Fatalf("list: %d %s", code, body)
	}
	if code, _ := do(t, s, "POST", fmt.Sprintf("/quarantine/%d/approve", items[0].ID), siteTok, ""); code != 403 {
		t.Fatal("site approved its own quarantined write")
	}
	code, body = do(t, s, "POST", fmt.Sprintf("/quarantine/%d/approve", items[0].ID), adminTok, "")
	if code != 200 || !strings.Contains(body, `"status":"approved"`) {
		t.Fatalf("approve: %d %s", code, body)
	}
	if code, _ := do(t, s, "POST", fmt.Sprintf("/quarantine/%d/discard", items[0].ID), adminTok, ""); code != 404 {
		t.Fatal("decided twice")
	}
	if code, _ := do(t, s, "POST", "/quarantine/abc/approve", adminTok, ""); code != 404 {
		t.Fatal("bad id accepted")
	}

	// A leaked partner token inflates the day's counters with valid-looking
	// writes; revert by source removes exactly its part.
	now = now.Add(time.Minute)
	for i := 0; i < 5; i++ {
		do(t, s, "POST", "/pipeline", partnerTok, pipelineJSON(visit))
	}
	do(t, s, "POST", "/pipeline", siteTok, pipelineJSON(visit))
	body = `{"source":"partner","sinceTime":"` + now.Add(-time.Second).Format(time.RFC3339) + `","dryRun":true}`
	code, out := do(t, s, "POST", "/revert", adminTok, body)
	var plan store.RevertPlan
	if code != 200 || json.Unmarshal([]byte(out), &plan) != nil || !plan.DryRun || plan.Commits != 5 || len(plan.Changes) != 3 {
		t.Fatalf("dry run: %d %s", code, out)
	}
	code, out = do(t, s, "POST", "/revert", adminTok, strings.Replace(body, `"dryRun":true`, `"dryRun":false`, 1))
	if code != 200 || json.Unmarshal([]byte(out), &plan) != nil || plan.Txid == 0 {
		t.Fatalf("revert: %d %s", code, out)
	}
	_, got := do(t, s, "POST", "/pipeline", adminTok, pipelineJSON(sitesim.Read([]string{day})))
	if !strings.Contains(got, `"dev:touch","2"`) || !strings.Contains(got, `"visit","2"`) {
		t.Fatalf("after revert: %s", got)
	}
	for _, bad := range []string{`{}`, `{"source":"partner"}`, `{"source":"partner","since":1,"sinceTime":"2026-01-01T00:00:00Z"}`, `{"source":"partner","since":1,"x":1}`, `not json`} {
		if code, _ := do(t, s, "POST", "/revert", adminTok, bad); code != 400 {
			t.Fatalf("bad revert body %s: %d", bad, code)
		}
	}
	if code, _ := do(t, s, "POST", "/revert", siteTok, body); code != 403 {
		t.Fatal("site reverted")
	}

	code, out = do(t, s, "GET", "/metrics", adminTok, "")
	var m struct {
		Verifiers  map[string]map[string]float64 `json:"verifiers"`
		Quarantine map[string]int                `json:"quarantine"`
	}
	if code != 200 || json.Unmarshal([]byte(out), &m) != nil || m.Verifiers["schema"]["checks"] < 7 || m.Quarantine["approved"] != 1 {
		t.Fatalf("metrics: %d %s", code, out)
	}
}
