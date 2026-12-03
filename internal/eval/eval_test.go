package eval

import (
	"os"
	"testing"
)

// TestEvaluation runs the attack evaluation at a smaller size and holds the
// results to fixed bars. Set VTDB_EVAL=1 (CI does, outside -race).
func TestEvaluation(t *testing.T) {
	if os.Getenv("VTDB_EVAL") == "" {
		t.Skip("set VTDB_EVAL=1 to run the attack evaluation")
	}
	rep, err := Run(Config{Seed: 7, Days: 3, VisitorsPerDay: 250}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Log("\n" + rep.Markdown())
	if rep.Control.Flagged() != 0 {
		t.Errorf("false positives on honest traffic: %d", rep.Control.Flagged())
	}
	min := map[string]float64{
		"bot flood": 0.75, "spoofed CV downloads": 0.8, "spoofed email clicks": 0.6,
		"malformed fields": 1, "protocol abuse": 1, "history rewrite": 1,
	}
	for _, a := range rep.Attacks {
		if bar, ok := min[a.Name]; ok && a.Rate() < bar {
			t.Errorf("%s: detected %.1f%%, bar %.0f%%", a.Name, 100*a.Rate(), 100*bar)
		}
		if a.Name == "malformed fields" && a.Rejected != a.Pipelines {
			t.Errorf("malformed writes must be rejected, not quarantined")
		}
	}
	for _, r := range rep.Reverts {
		if r.Removed() != 1 || r.KeptHonest() != 1 || r.FieldsDifferent != 0 {
			t.Errorf("revert (verifiers %v): removed %.2f%%, kept %.2f%%, %d fields differ", r.Verify, 100*r.Removed(), 100*r.KeptHonest(), r.FieldsDifferent)
		}
	}
}
