// Package compat runs the same pipelines against two Redis-compatible
// targets (real Redis, VT-DB, or Upstash itself) and reports every reply
// that differs.
package compat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Result is one normalized reply: Err, or Val of nil, int64, string, []string.
type Result struct {
	Val any
	Err string
}

func (r Result) String() string {
	if r.Err != "" {
		return "error " + strconv.Quote(r.Err)
	}
	b, _ := json.Marshal(r.Val)
	return string(b)
}

// Target runs a pipeline.
type Target interface {
	Name() string
	Run(cmds [][]string) ([]Result, error)
}

// HTTP is a target speaking the Upstash REST /pipeline format.
type HTTP struct {
	URL, Token string
	Client     *http.Client
}

func (*HTTP) Name() string { return "vtdb" }

// Run sends canonical integers as JSON numbers (as the portfolio's
// JavaScript client does) and everything else as strings.
func (h *HTTP) Run(cmds [][]string) ([]Result, error) {
	body := make([][]any, len(cmds))
	for i, c := range cmds {
		body[i] = make([]any, len(c))
		for j, a := range c {
			body[i][j] = a
			if n, err := strconv.ParseInt(a, 10, 64); err == nil && strconv.FormatInt(n, 10) == a && n > -1<<53 && n < 1<<53 {
				body[i][j] = json.Number(a)
			}
		}
	}
	enc, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest("POST", strings.TrimRight(h.URL, "/")+"/pipeline", bytes.NewReader(enc))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	req.Header.Set("Content-Type", "application/json")
	client := h.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, raw)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var replies []map[string]any
	if err := dec.Decode(&replies); err != nil {
		return nil, fmt.Errorf("decode %s: %w", raw, err)
	}
	if len(replies) != len(cmds) {
		return nil, fmt.Errorf("%d replies for %d commands", len(replies), len(cmds))
	}
	out := make([]Result, len(cmds))
	for i, r := range replies {
		if e, ok := r["error"]; ok {
			s, _ := e.(string)
			out[i] = Result{Err: s}
			continue
		}
		v, ok := r["result"]
		if !ok {
			return nil, fmt.Errorf("reply %d has neither result nor error", i)
		}
		out[i] = Result{Val: v}
	}
	return out, nil
}

// normalize maps both targets' values onto one representation: int64 for
// integers, []string for arrays, and HGETALL pairs sorted by field (Redis's
// hash order is an implementation detail; clients read it as a map).
func normalize(cmd []string, r Result) Result {
	switch v := r.Val.(type) {
	case json.Number:
		if n, err := v.Int64(); err == nil {
			r.Val = n
		}
	case []any:
		ss := make([]string, len(v))
		for i, x := range v {
			s, ok := x.(string)
			if !ok {
				return r
			}
			ss[i] = s
		}
		r.Val = ss
	}
	if ss, ok := r.Val.([]string); ok && strings.EqualFold(cmd[0], "HGETALL") && len(ss)%2 == 0 {
		type kv struct{ k, v string }
		pairs := make([]kv, len(ss)/2)
		for i := range pairs {
			pairs[i] = kv{ss[2*i], ss[2*i+1]}
		}
		sort.Slice(pairs, func(i, j int) bool { return pairs[i].k < pairs[j].k })
		out := make([]string, 0, len(ss))
		for _, p := range pairs {
			out = append(out, p.k, p.v)
		}
		r.Val = out
	}
	return r
}

func same(cmd []string, a, b Result, looseTTL bool) bool {
	a, b = normalize(cmd, a), normalize(cmd, b)
	if looseTTL && strings.EqualFold(cmd[0], "TTL") && a.Err == "" && b.Err == "" {
		// The two servers read their clocks a few milliseconds apart, so a
		// TTL that sits on a rounding boundary may differ by one second.
		x, ok1 := a.Val.(int64)
		y, ok2 := b.Val.(int64)
		if ok1 && ok2 && x >= 0 && y >= 0 {
			return x-y <= 1 && y-x <= 1
		}
	}
	return reflect.DeepEqual(a, b)
}

// Step is one pipeline, optionally followed by a pause.
type Step struct {
	Cmds  [][]string
	Sleep time.Duration
	// LooseTTL lets TTL replies differ by one second. Random runs need it:
	// a key set early and read much later can sit on a rounding boundary
	// that the two servers' clocks straddle. Scripted steps compare exactly.
	LooseTTL bool
}

// Diff is one reply that differs.
type Diff struct {
	Step, Index int
	Cmd         []string
	A, B        Result
}

func (d Diff) String() string {
	return fmt.Sprintf("step %d cmd %d %q:\n    a: %s\n    b: %s", d.Step, d.Index, d.Cmd, normalize(d.Cmd, d.A), normalize(d.Cmd, d.B))
}

// Report summarises a run.
type Report struct {
	Pipelines, Commands int
	Diffs               []Diff
}

// Compare runs every step on a and then b, interleaved so that both see
// nearly the same clock, and collects the replies that differ.
func Compare(a, b Target, steps []Step) (Report, error) {
	var rep Report
	for i, st := range steps {
		ra, err := a.Run(st.Cmds)
		if err != nil {
			return rep, fmt.Errorf("step %d on %s: %w", i, a.Name(), err)
		}
		rb, err := b.Run(st.Cmds)
		if err != nil {
			return rep, fmt.Errorf("step %d on %s: %w", i, b.Name(), err)
		}
		rep.Pipelines++
		rep.Commands += len(st.Cmds)
		for j, c := range st.Cmds {
			if !same(c, ra[j], rb[j], st.LooseTTL) {
				rep.Diffs = append(rep.Diffs, Diff{Step: i, Index: j, Cmd: c, A: ra[j], B: rb[j]})
			}
		}
		time.Sleep(st.Sleep)
	}
	return rep, nil
}
