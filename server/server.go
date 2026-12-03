// Package server exposes a Store over HTTP using the subset of the Upstash
// Redis REST API the portfolio uses: POST /pipeline with a bearer token.
//
//	POST /pipeline   body: [["HINCRBY","k","f",1],["EXPIRE","k",60]]
//	                 reply: [{"result":1},{"result":1}]  (or {"error":"..."})
//	GET  /healthz    "ok"
//
// Each bearer token maps to a source id. The whole pipeline runs as one
// transaction, and every value it writes is stamped with that source.
package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"github.com/Shanks07-404/vtdb/store"
)

// MinTokenLen is the shortest bearer token accepted in configuration.
const MinTokenLen = 16

// ParseTokens reads "token=source,token=source" (the VTDB_TOKENS format).
func ParseTokens(spec string) (map[string]string, error) {
	out := map[string]string{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		tok, src, ok := strings.Cut(part, "=")
		if !ok {
			return nil, errors.New("tokens: expected token=source")
		}
		if len(tok) < MinTokenLen {
			return nil, fmt.Errorf("tokens: token for %q is shorter than %d characters", src, MinTokenLen)
		}
		if !store.ValidSource(src) || store.ReservedSource(src) {
			return nil, fmt.Errorf("tokens: invalid source id %q", src)
		}
		if _, dup := out[tok]; dup {
			return nil, fmt.Errorf("tokens: token for %q listed twice", src)
		}
		out[tok] = src
	}
	if len(out) == 0 {
		return nil, errors.New("tokens: none configured")
	}
	return out, nil
}

type token struct {
	sum    [32]byte
	source string
}

// Server is the HTTP front end. It implements http.Handler.
type Server struct {
	st     *store.Store
	tokens []token
	lim    Limits
	logf   func(string, ...any)
	signer ed25519.PrivateKey // nil: integrity endpoints answer 501
	admins map[string]bool    // sources allowed to read the commit log
}

// New builds a server. tokens maps bearer token -> source id.
func New(st *store.Store, tokens map[string]string, lim Limits) (*Server, error) {
	if len(tokens) == 0 {
		return nil, errors.New("server: no tokens configured")
	}
	s := &Server{st: st, lim: lim, logf: log.Printf, admins: map[string]bool{"admin": true}}
	for tok, src := range tokens {
		if !store.ValidSource(src) || store.ReservedSource(src) {
			return nil, fmt.Errorf("server: invalid source id %q", src)
		}
		s.tokens = append(s.tokens, token{sha256.Sum256([]byte(tok)), src})
	}
	return s, nil
}

// SetLogger replaces the error logger (default log.Printf).
func (s *Server) SetLogger(f func(string, ...any)) { s.logf = f }

// authenticate maps the bearer token to its source. It compares SHA-256
// digests in constant time against every configured token, so neither the
// token's length nor which entry matched shows up in the timing.
func (s *Server) authenticate(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) < len(p) || !strings.EqualFold(h[:len(p)], p) {
		return "", false
	}
	sum := sha256.Sum256([]byte(h[len(p):]))
	source, found := "", 0
	for _, t := range s.tokens {
		eq := subtle.ConstantTimeCompare(sum[:], t.sum[:])
		if eq == 1 {
			source = t.source
		}
		found |= eq
	}
	return source, found == 1
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok\n")
	case "/pipeline":
		s.pipeline(w, r)
	case "/root", "/roots", "/proof", "/commits":
		s.integrity(w, r)
	case "/quarantine", "/revert", "/metrics":
		s.admin(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/quarantine/") {
			s.admin(w, r)
			return
		}
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) pipeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	source, ok := s.authenticate(r)
	if !ok {
		unauthorized(w)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.lim.MaxBody))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body is larger than %d bytes", s.lim.MaxBody))
			return
		}
		writeError(w, http.StatusBadRequest, "could not read request body")
		return
	}
	cmds, err := ParsePipeline(body, s.lim)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	replies, err := s.st.Exec(source, cmds)
	if err != nil {
		s.logf("vtdb: pipeline from %s failed: %v", source, err)
		writeError(w, http.StatusInternalServerError, "internal error: nothing was committed")
		return
	}
	writeJSON(w, http.StatusOK, EncodeReplies(replies))
}

// EncodeReplies builds the Upstash reply shape.
func EncodeReplies(rs []store.Reply) []map[string]any {
	out := make([]map[string]any, len(rs))
	for i, r := range rs {
		if r.Err != "" {
			out[i] = map[string]any{"error": r.Err}
		} else {
			out[i] = map[string]any{"result": r.Val}
		}
	}
	return out
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		code = http.StatusInternalServerError
		buf.Reset()
		buf.WriteString(`{"error":"internal error"}` + "\n")
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	w.Write(buf.Bytes())
}
