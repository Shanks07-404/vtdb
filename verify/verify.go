// Package verify decides whether a write should be trusted before it is
// committed. It is the storage-layer form of the four verification modules
// from my RAG data-integrity work: range validation, cross-field
// correlation, consistency with history, and protocol consistency.
//
// A Policy runs every Verifier on each write pipeline (inside the write
// transaction, against the state before the pipeline). The strictest verdict
// wins: Accept commits it, Quarantine stores it aside where reads can't see
// it until an admin approves or discards it, Reject refuses it.
package verify

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Action is a verdict's decision. Higher is stricter.
type Action int

const (
	Accept Action = iota
	Quarantine
	Reject
)

func (a Action) String() string {
	switch a {
	case Accept:
		return "accept"
	case Quarantine:
		return "quarantine"
	case Reject:
		return "reject"
	}
	return fmt.Sprintf("action(%d)", int(a))
}

// Write is one pipeline as the verifiers see it.
type Write struct {
	Source string
	Time   time.Time
	Cmds   [][]string // command names upper-cased
}

// NewWrite copies cmds and upper-cases the command names.
func NewWrite(source string, at time.Time, cmds [][]string) *Write {
	w := &Write{Source: source, Time: at, Cmds: make([][]string, len(cmds))}
	for i, c := range cmds {
		w.Cmds[i] = append([]string(nil), c...)
		if len(c) > 0 {
			w.Cmds[i][0] = strings.ToUpper(c[0])
		}
	}
	return w
}

var readOnly = map[string]bool{"GET": true, "TTL": true, "HLEN": true, "HGETALL": true, "PING": true}

// HasWrites reports whether any command could change data. Read-only
// pipelines are never verified.
func (w *Write) HasWrites() bool {
	for _, c := range w.Cmds {
		if len(c) == 0 || !readOnly[c[0]] {
			return true
		}
	}
	return false
}

// View is read access to the committed state the pipeline would change.
type View interface {
	// HashGetAll returns the hash's fields (empty if the key is missing or
	// isn't a hash).
	HashGetAll(key string) (map[string]string, error)
}

// Verdict is one verifier's opinion.
type Verdict struct {
	Action  Action
	Score   float64 // how far past the threshold (0 when accepted)
	Reasons []string
}

// Verifier checks a write.
type Verifier interface {
	Name() string
	Check(w *Write, v View) (Verdict, error)
}

// Observer is implemented by verifiers that learn from traffic (history).
// Observe is called once per verified pipeline with the final decision.
type Observer interface {
	Observe(w *Write, final Action)
}

// Finding is a non-accept verdict and who gave it.
type Finding struct {
	Verifier string
	Verdict  Verdict
}

// Decision is the policy's combined verdict.
type Decision struct {
	Action   Action
	Findings []Finding
}

// Reasons lists every finding as "verifier: reason".
func (d Decision) Reasons() []string {
	var out []string
	for _, f := range d.Findings {
		for _, r := range f.Verdict.Reasons {
			out = append(out, f.Verifier+": "+r)
		}
	}
	return out
}

// Stat counts what one verifier did.
type Stat struct {
	Checks, Quarantines, Rejects int64
	Nanos                        int64 // total time spent checking
}

// Policy is the set of verifiers applied to writes from non-exempt sources.
type Policy struct {
	Verifiers []Verifier
	Exempt    map[string]bool

	mu    sync.Mutex
	stats map[string]*Stat
}

// NewPolicy builds a policy. Exempt sources (e.g. admin, migration) are
// never checked.
func NewPolicy(exempt []string, vs ...Verifier) *Policy {
	p := &Policy{Verifiers: vs, Exempt: map[string]bool{}, stats: map[string]*Stat{}}
	for _, s := range exempt {
		p.Exempt[s] = true
	}
	return p
}

// Applies reports whether w must be checked.
func (p *Policy) Applies(w *Write) bool { return !p.Exempt[w.Source] && w.HasWrites() }

// Check runs every verifier (no short-circuit, so each one's statistics
// are complete) and combines them: the strictest action wins.
func (p *Policy) Check(w *Write, v View) (Decision, error) {
	cv := &cachedView{View: v, hashes: map[string]map[string]string{}}
	var d Decision
	for _, vf := range p.Verifiers {
		start := time.Now()
		vd, err := vf.Check(w, cv)
		el := time.Since(start)
		if err != nil {
			return Decision{}, fmt.Errorf("verify: %s: %w", vf.Name(), err)
		}
		p.mu.Lock()
		st := p.stats[vf.Name()]
		if st == nil {
			st = &Stat{}
			p.stats[vf.Name()] = st
		}
		st.Checks++
		st.Nanos += el.Nanoseconds()
		switch vd.Action {
		case Quarantine:
			st.Quarantines++
		case Reject:
			st.Rejects++
		}
		p.mu.Unlock()
		if vd.Action != Accept {
			d.Findings = append(d.Findings, Finding{vf.Name(), vd})
			d.Action = max(d.Action, vd.Action)
		}
	}
	return d, nil
}

// Observe tells learning verifiers how a pipeline was decided.
func (p *Policy) Observe(w *Write, final Action) {
	for _, vf := range p.Verifiers {
		if o, ok := vf.(Observer); ok {
			o.Observe(w, final)
		}
	}
}

// Stats returns a copy of every verifier's counters, by name.
func (p *Policy) Stats() map[string]Stat {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]Stat{}
	for k, v := range p.stats {
		out[k] = *v
	}
	return out
}

// Names lists the verifiers in order.
func (p *Policy) Names() []string {
	var out []string
	for _, v := range p.Verifiers {
		out = append(out, v.Name())
	}
	return out
}

// cachedView reads each hash at most once per check.
type cachedView struct {
	View
	hashes map[string]map[string]string
}

func (c *cachedView) HashGetAll(key string) (map[string]string, error) {
	if h, ok := c.hashes[key]; ok {
		return h, nil
	}
	h, err := c.View.HashGetAll(key)
	if err != nil {
		return nil, err
	}
	c.hashes[key] = h
	return h, nil
}
