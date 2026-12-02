package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/attest"
	"github.com/Shanks07-404/vtdb/store"
)

// Integrity endpoints:
//
//	GET /root                          public: the current commit, signed now
//	GET /roots                         public: current + every retained daily snapshot, signed
//	GET /proof?key=K[&field=F][&txid=N]  any token: signed proof bundle for a key (or hash field)
//	GET /commits?since=N&source=S&limit=L  admin sources: the commit log

// SetSigner sets the Ed25519 key used to sign roots.
func (s *Server) SetSigner(key ed25519.PrivateKey) { s.signer = key }

// SetAdmins replaces the sources allowed to read the commit log (default "admin").
func (s *Server) SetAdmins(sources ...string) {
	s.admins = map[string]bool{}
	for _, src := range sources {
		s.admins[src] = true
	}
}

func (s *Server) integrity(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	switch r.URL.Path {
	case "/root", "/roots":
		if s.noSigner(w) {
			return
		}
		cur := s.current()
		if r.URL.Path == "/root" {
			writeJSON(w, http.StatusOK, cur.ToJSON())
			return
		}
		out := struct {
			Current   attest.RootJSON   `json:"current"`
			Snapshots []attest.RootJSON `json:"snapshots"`
		}{Current: cur.ToJSON(), Snapshots: []attest.RootJSON{}}
		for _, sn := range s.st.DB().Snapshots() {
			if sn.Persisted {
				out.Snapshots = append(out.Snapshots, attest.Sign(s.signer, attest.Root{Txid: sn.Txid, RootHash: sn.RootHash, Time: sn.Time}).ToJSON())
			}
		}
		writeJSON(w, http.StatusOK, out)
	case "/proof":
		source, ok := s.authenticate(r)
		if !ok {
			unauthorized(w)
			return
		}
		if s.noSigner(w) {
			return
		}
		q := r.URL.Query()
		key, hasKey := q["key"]
		if !hasKey || len(key) != 1 || len(key[0]) > s.lim.MaxArgBytes {
			writeError(w, http.StatusBadRequest, "one key parameter is required")
			return
		}
		var field *string
		if f, ok := q["field"]; ok {
			if len(f) != 1 || len(f[0]) > s.lim.MaxArgBytes {
				writeError(w, http.StatusBadRequest, "at most one field parameter")
				return
			}
			field = &f[0]
		}
		var txid uint64
		if t := q.Get("txid"); t != "" {
			var err error
			if txid, err = strconv.ParseUint(t, 10, 64); err != nil || txid == 0 {
				writeError(w, http.StatusBadRequest, "txid must be a positive integer")
				return
			}
		}
		kp, err := s.st.Prove(txid, key[0], field)
		switch {
		case errors.Is(err, vtdb.ErrNoSnapshot):
			writeError(w, http.StatusNotFound, "that commit is not retained")
			return
		case err != nil:
			s.logf("vtdb: proof for %s failed: %v", source, err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		writeJSON(w, http.StatusOK, attest.NewBundle(s.signer, kp))
	case "/commits":
		source, ok := s.authenticate(r)
		if !ok {
			unauthorized(w)
			return
		}
		if !s.admins[source] {
			writeError(w, http.StatusForbidden, "the commit log is for admin sources only")
			return
		}
		q := r.URL.Query()
		since, err1 := parseUint(q.Get("since"), 0)
		limit, err2 := parseUint(q.Get("limit"), 100)
		if err1 != nil || err2 != nil || limit == 0 || limit > 1000 {
			writeError(w, http.StatusBadRequest, "since must be a commit number and limit 1-1000")
			return
		}
		commits, err := s.st.Commits(since, q.Get("source"), int(limit))
		if err != nil {
			s.logf("vtdb: reading the commit log failed: %v", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		out := make([]commitJSON, len(commits))
		for i, c := range commits {
			out[i] = encodeCommit(c)
		}
		writeJSON(w, http.StatusOK, out)
	}
}

func parseUint(s string, def uint64) (uint64, error) {
	if s == "" {
		return def, nil
	}
	return strconv.ParseUint(s, 10, 64)
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, "Unauthorized")
}

func (s *Server) noSigner(w http.ResponseWriter) bool {
	if s.signer == nil {
		writeError(w, http.StatusNotImplemented, "root signing is not configured (VTDB_SIGNING_KEY_FILE)")
		return true
	}
	return false
}

func (s *Server) current() attest.Signed {
	var r attest.Root
	_ = s.st.DB().View(func(tx *vtdb.Tx) error {
		r = attest.Root{Txid: tx.Txid(), RootHash: tx.RootHash(), Time: s.st.Now()}
		return nil
	})
	return attest.Sign(s.signer, r)
}

type changeJSON struct {
	Kind       string  `json:"kind"`   // put | delete
	Cause      string  `json:"cause"`  // write | expiry
	Record     string  `json:"record"` // string | hashField | meta
	Key        string  `json:"key"`
	Field      *string `json:"field,omitempty"`
	Delta      *int64  `json:"delta,omitempty"`
	NewHash    string  `json:"newHash,omitempty"`
	PrevHash   string  `json:"prevHash,omitempty"`
	PrevSource string  `json:"prevSource,omitempty"`
	PrevTimeMs int64   `json:"prevTimeMs,omitempty"`
}

type commitJSON struct {
	Txid     uint64       `json:"txid"`
	Source   string       `json:"source"`
	Time     string       `json:"time"`
	PrevRoot string       `json:"prevRoot"`
	Changes  []changeJSON `json:"changes"`
}

func encodeCommit(c store.Commit) commitJSON {
	out := commitJSON{Txid: c.Txid, Source: c.Stamp.Source, PrevRoot: hex.EncodeToString(c.PrevRoot[:]),
		Time: time.UnixMilli(c.Stamp.Time).UTC().Format("2006-01-02T15:04:05.000Z07:00"), Changes: []changeJSON{}}
	for _, ch := range c.Changes {
		j := changeJSON{Kind: "put", Cause: "write", Key: ch.Rec.Key}
		if ch.Kind == store.ChangeDelete {
			j.Kind = "delete"
		} else {
			j.NewHash = hex.EncodeToString(ch.NewHash[:])
		}
		if ch.Cause == store.CauseExpiry {
			j.Cause = "expiry"
		}
		switch ch.Rec.Kind {
		case 's':
			j.Record = "string"
		case 'h':
			j.Record, j.Field = "hashField", &ch.Rec.Field
		case 'm':
			j.Record = "meta"
		}
		if ch.HasDelta {
			d := ch.Delta
			j.Delta = &d
		}
		if ch.HasPrev {
			j.PrevHash = hex.EncodeToString(ch.PrevHash[:])
			if st, ok := ch.PrevStamp(); ok {
				j.PrevSource, j.PrevTimeMs = st.Source, st.Time
			}
		}
		out.Changes = append(out.Changes, j)
	}
	return out
}
