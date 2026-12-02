package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

var fuzzSeeds = []string{
	`[["HINCRBY","vt3:2026-12-02","src:direct",1],["EXPIRE","vt3:2026-12-02",34560000]]`,
	`[["SET","vt3:rl:x",0,"EX",60,"NX"],["INCR","vt3:rl:x"]]`,
	`[["HGETALL","vt3:2026-12-01"],["HLEN","vt3:2026-12-01"]]`,
	`[["GET","k"],["DEL","k","j"],["TTL","k"],["PING"],["PING","hi"]]`,
	`[]`, `[[]]`, `[["a"]] `, ` [ [ "a" , 1.5e3 , -0 ] ] `, `[["é\ud800\n"]]`,
	`[["SET","k",null]]`, `[["SET","k",1e999]]`, `{"a":1}`, `[[["x"]]]`, `[["x"],]`, `[["x"]]]`, ``,
}

// refParse is the specification ParsePipeline must match: decode with the
// standard library, then apply the shape rules and limits.
func refParse(data []byte, lim Limits) ([][]string, bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var raw []any
	if err := dec.Decode(&raw); err != nil || raw == nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	if len(raw) > lim.MaxCommands {
		return nil, false
	}
	out := [][]string{}
	for _, c := range raw {
		args, ok := c.([]any)
		if !ok || len(args) == 0 || len(args) > lim.MaxArgs {
			return nil, false
		}
		var cmd []string
		for _, a := range args {
			var s string
			switch v := a.(type) {
			case string:
				s = v
			case json.Number:
				var err error
				if s, err = numberArg(v); err != nil {
					return nil, false
				}
			default:
				return nil, false
			}
			if len(s) > lim.MaxArgBytes {
				return nil, false
			}
			cmd = append(cmd, s)
		}
		out = append(out, cmd)
	}
	return out, true
}

// FuzzParsePipeline checks the streaming parser against the reference
// decoder (accept exactly the same inputs, produce the same commands) and
// that its output survives a round trip.
func FuzzParsePipeline(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add([]byte(s))
	}
	lim := Limits{MaxBody: 1 << 20, MaxCommands: 8, MaxArgs: 6, MaxArgBytes: 24}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := ParsePipeline(data, lim)
		want, ok := refParse(data, lim)
		if (err == nil) != ok {
			t.Fatalf("parser accepted=%v (%v), reference accepted=%v, input %q", err == nil, err, ok, data)
		}
		if !ok {
			return
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("parser %q != reference %q", got, want)
		}
		enc, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParsePipeline(enc, lim)
		if err != nil || !reflect.DeepEqual(again, got) {
			t.Fatalf("round trip: %q -> %s -> %q (%v)", got, enc, again, err)
		}
	})
}

// FuzzHandler drives the whole HTTP path with arbitrary bodies and
// credentials. Every response must be well-formed JSON with a sensible
// status, a 200 must carry one reply per command, and the database and its
// type layer must stay consistent.
func FuzzHandler(f *testing.F) {
	for i, s := range fuzzSeeds {
		f.Add([]byte(s), uint8(i))
	}
	lim := Limits{MaxBody: 2048, MaxCommands: 16, MaxArgs: 8, MaxArgBytes: 300}
	s, st := newServer(f, lim)
	n := 0
	f.Fuzz(func(t *testing.T, body []byte, auth uint8) {
		req := httptest.NewRequest("POST", "/pipeline", bytes.NewReader(body))
		switch auth % 4 {
		case 0, 1:
			req.Header.Set("Authorization", "Bearer "+siteTok)
		case 2:
			req.Header.Set("Authorization", "Bearer "+adminTok)
		case 3:
			req.Header.Set("Authorization", "Bearer "+string(body[:min(len(body), 20)]))
		}
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		out := rec.Body.Bytes()
		if !json.Valid(out) {
			t.Fatalf("status %d, invalid JSON reply %q", rec.Code, out)
		}
		switch rec.Code {
		case http.StatusOK:
			cmds, err := ParsePipeline(body, lim)
			if err != nil {
				t.Fatalf("200 for a body the parser rejects: %v", err)
			}
			var replies []map[string]json.RawMessage
			if err := json.Unmarshal(out, &replies); err != nil || len(replies) != len(cmds) {
				t.Fatalf("%d replies for %d commands (%v): %s", len(replies), len(cmds), err, out)
			}
			for _, r := range replies {
				_, isRes := r["result"]
				_, isErr := r["error"]
				if len(r) != 1 || isRes == isErr {
					t.Fatalf("malformed reply %s", out)
				}
			}
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnauthorized:
			if auth%4 != 3 && rec.Code == http.StatusUnauthorized {
				t.Fatalf("valid token refused")
			}
		default:
			t.Fatalf("status %d: %s", rec.Code, out)
		}
		if n++; n%500 == 0 {
			if err := st.CheckLayout(); err != nil {
				t.Fatal(err)
			}
			if _, err := st.DB().Check(); err != nil {
				t.Fatal(err)
			}
		}
	})
}
