package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/store"
)

// Admin endpoints (admin sources only):
//
//	GET  /quarantine?status=pending&limit=50   quarantined / rejected pipelines
//	POST /quarantine/{id}/approve              apply it as its original source
//	POST /quarantine/{id}/discard              never apply it
//	POST /revert  {"source":"x","since":N | "sinceTime":"RFC3339","dryRun":true,"keepQuarantine":false}
//	GET  /metrics                              verifier counts and latency, quarantine counts

func (s *Server) admin(w http.ResponseWriter, r *http.Request) {
	source, ok := s.authenticate(r)
	if !ok {
		unauthorized(w)
		return
	}
	if !s.admins[source] {
		writeError(w, http.StatusForbidden, "admin sources only")
		return
	}
	path := r.URL.Path
	switch {
	case path == "/quarantine":
		if !method(w, r, http.MethodGet) {
			return
		}
		limit, err := parseUint(r.URL.Query().Get("limit"), 50)
		if err != nil || limit == 0 || limit > 1000 {
			writeError(w, http.StatusBadRequest, "limit must be 1-1000")
			return
		}
		items, err := s.st.Quarantined(r.URL.Query().Get("status"), int(limit))
		if err != nil {
			s.internal(w, "listing quarantine", err)
			return
		}
		if items == nil {
			items = []store.QItem{}
		}
		writeJSON(w, http.StatusOK, items)
	case strings.HasPrefix(path, "/quarantine/"):
		if !method(w, r, http.MethodPost) {
			return
		}
		idStr, verb, _ := strings.Cut(strings.TrimPrefix(path, "/quarantine/"), "/")
		id, err := strconv.ParseUint(idStr, 10, 64)
		if err != nil || (verb != "approve" && verb != "discard") {
			writeError(w, http.StatusNotFound, "not found")
			return
		}
		var replies []store.Reply
		if verb == "approve" {
			replies, err = s.st.Approve(id, source)
		} else {
			err = s.st.Discard(id, source)
		}
		switch {
		case errors.Is(err, store.ErrNoQuarantine):
			writeError(w, http.StatusNotFound, "no pending quarantine entry with that id")
		case err != nil:
			s.internal(w, "deciding quarantine", err)
		case verb == "approve":
			writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": store.QApproved, "replies": EncodeReplies(replies)})
		default:
			writeJSON(w, http.StatusOK, map[string]any{"id": id, "status": store.QDiscarded})
		}
	case path == "/revert":
		if !method(w, r, http.MethodPost) {
			return
		}
		var req struct {
			Source         string `json:"source"`
			Since          uint64 `json:"since"`
			SinceTime      string `json:"sinceTime"`
			DryRun         bool   `json:"dryRun"`
			KeepQuarantine bool   `json:"keepQuarantine"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, 4096))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil || req.Source == "" || (req.Since == 0) == (req.SinceTime == "") {
			writeError(w, http.StatusBadRequest, `body: {"source": "...", "since": <commit> or "sinceTime": "<RFC 3339>", "dryRun": bool}`)
			return
		}
		since := req.Since
		if req.SinceTime != "" {
			t, err := time.Parse(time.RFC3339, req.SinceTime)
			if err != nil {
				writeError(w, http.StatusBadRequest, "sinceTime must be RFC 3339")
				return
			}
			if since, err = s.st.TxidAt(t); err != nil {
				s.internal(w, "finding the commit", err)
				return
			}
		}
		plan, err := s.st.Revert(store.RevertRequest{Source: req.Source, Since: since, By: source, DryRun: req.DryRun, KeepQuarantine: req.KeepQuarantine})
		if err != nil {
			if strings.Contains(err.Error(), "invalid source") {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
			s.internal(w, "revert", err)
			return
		}
		writeJSON(w, http.StatusOK, plan)
	case path == "/metrics":
		if !method(w, r, http.MethodGet) {
			return
		}
		type vstat struct {
			Checks      int64   `json:"checks"`
			Quarantines int64   `json:"quarantines"`
			Rejects     int64   `json:"rejects"`
			AvgMicros   float64 `json:"avgMicros"`
		}
		out := struct {
			Txid       uint64           `json:"txid"`
			Verifiers  map[string]vstat `json:"verifiers"`
			Quarantine map[string]int   `json:"quarantine"`
		}{Verifiers: map[string]vstat{}, Quarantine: map[string]int{}}
		_ = s.st.DB().View(func(tx *vtdb.Tx) error { out.Txid = tx.Txid(); return nil })
		if p := s.st.Policy(); p != nil {
			for name, st := range p.Stats() {
				v := vstat{Checks: st.Checks, Quarantines: st.Quarantines, Rejects: st.Rejects}
				if st.Checks > 0 {
					v.AvgMicros = float64(st.Nanos) / float64(st.Checks) / 1000
				}
				out.Verifiers[name] = v
			}
		}
		items, err := s.st.Quarantined("", 0)
		if err != nil {
			s.internal(w, "metrics", err)
			return
		}
		for _, it := range items {
			out.Quarantine[it.Status]++
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func method(w http.ResponseWriter, r *http.Request, m string) bool {
	if r.Method != m {
		w.Header().Set("Allow", m)
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return false
	}
	return true
}

func (s *Server) internal(w http.ResponseWriter, what string, err error) {
	s.logf("vtdb: %s failed: %v", what, err)
	writeError(w, http.StatusInternalServerError, "internal error")
}
