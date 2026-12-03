package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Shanks07-404/vtdb/attest"
	"github.com/Shanks07-404/vtdb/store"
)

// keygen <keyfile>: write a new Ed25519 signing key (hex seed, mode 0600)
// and print its public key.
func keygen(args []string) error {
	if len(args) != 1 {
		usage()
	}
	key, seed, err := attest.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(seed + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	fmt.Printf("public key %x\nkey id     %s\n", []byte(pub), attest.KeyID(pub))
	return nil
}

func trustedKey(fs *flag.FlagSet, args []string) (ed25519.PublicKey, []string, error) {
	pubHex := fs.String("pub", os.Getenv("VTDB_PUBLIC_KEY"), "trusted public key in hex (default $VTDB_PUBLIC_KEY)")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	if *pubHex == "" {
		return nil, nil, errors.New("a trusted public key is required (-pub or $VTDB_PUBLIC_KEY): without it a signature proves nothing")
	}
	pub, err := attest.ParsePublicKey(*pubHex)
	return pub, fs.Args(), err
}

// verifyBundle: verify [-pub HEX] <bundle.json | ->: check a proof bundle offline.
func verifyBundle(args []string) error {
	pub, rest, err := trustedKey(flag.NewFlagSet("verify", flag.ExitOnError), args)
	if err != nil {
		return err
	}
	if len(rest) != 1 {
		usage()
	}
	var raw []byte
	if rest[0] == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	} else {
		raw, err = os.ReadFile(rest[0])
	}
	if err != nil {
		return err
	}
	b, err := attest.DecodeBundle(raw)
	if err != nil {
		return err
	}
	root, f, err := b.Verify(pub)
	if err != nil {
		return err
	}
	at := func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }
	fmt.Printf("verified: commit %d, root %x, signed by %s, current at %s\n", root.Txid, root.RootHash, attest.KeyID(root.PublicKey), at(root.Time))
	what := fmt.Sprintf("key %q", b.Key)
	if b.Field != nil {
		what += fmt.Sprintf(" field %q", *b.Field)
	}
	switch {
	case !f.Exists:
		fmt.Printf("%s: absent\n", what)
		return nil
	case f.ExpiredAt(root.Time):
		fmt.Printf("%s: %s, expired at %s (not yet removed)\n", what, f.Type, at(f.Expires))
	default:
		exp := "no expiry"
		if !f.Expires.IsZero() {
			exp = "expires " + at(f.Expires)
		}
		fmt.Printf("%s: %s, %s, set by %s at %s\n", what, f.Type, exp, f.MetaBy.Source, at(time.UnixMilli(f.MetaBy.Time)))
	}
	if f.HasValue {
		fmt.Printf("value %q, written by %s at %s\n", f.Value, f.ValueBy.Source, at(time.UnixMilli(f.ValueBy.Time)))
	} else if b.Field != nil {
		fmt.Println("field: absent")
	}
	return nil
}

// audit [-pub HEX] -url URL <dir>: compare the server's roots with the
// published log in dir (rollback or edited history fails), then add any new
// retained snapshot roots to dir, one file per commit.
func audit(args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	url := fs.String("url", os.Getenv("VTDB_URL"), "server base URL (default $VTDB_URL)")
	pub, rest, err := trustedKey(fs, args)
	if err != nil {
		return err
	}
	if len(rest) != 1 || *url == "" {
		usage()
	}
	dir := rest[0]
	published, err := readPublished(dir, pub)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(strings.TrimRight(*url, "/") + "/roots")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET /roots: HTTP %d", resp.StatusCode)
	}
	var roots struct {
		Current   attest.RootJSON   `json:"current"`
		Snapshots []attest.RootJSON `json:"snapshots"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&roots); err != nil {
		return err
	}
	cur, err := roots.Current.FromJSON()
	if err == nil {
		err = cur.Verify(pub)
	}
	if err != nil {
		return fmt.Errorf("current root: %w", err)
	}
	var retained []attest.Signed
	for _, j := range roots.Snapshots {
		s, err := j.FromJSON()
		if err == nil {
			err = s.Verify(pub)
		}
		if err != nil {
			return fmt.Errorf("snapshot %d: %w", j.Txid, err)
		}
		retained = append(retained, s)
	}
	missing, err := attest.CheckHistory(published, cur, retained)
	if err != nil {
		return err
	}
	have := map[uint64]bool{}
	for _, p := range published {
		have[p.Txid] = true
	}
	added := 0
	for _, s := range retained {
		if have[s.Txid] {
			continue
		}
		b, _ := json.MarshalIndent(s.ToJSON(), "", "  ")
		name := filepath.Join(dir, fmt.Sprintf("%s-%010d.json", s.Time.UTC().Format("2006-01-02"), s.Txid))
		if err := os.WriteFile(name, append(b, '\n'), 0o644); err != nil {
			return err
		}
		added++
	}
	fmt.Printf("ok: %d published roots consistent with commit %d (%d no longer retained), %d added\n", len(published), cur.Txid, len(missing), added)
	return nil
}

func readPublished(dir string, pub ed25519.PublicKey) ([]attest.Signed, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	var out []attest.Signed
	for _, n := range names {
		raw, err := os.ReadFile(n)
		if err != nil {
			return nil, err
		}
		var j attest.RootJSON
		if err := json.Unmarshal(raw, &j); err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		s, err := j.FromJSON()
		if err == nil {
			err = s.Verify(pub)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// printLog prints the commit log from commit since.
func printLog(st *store.Store, since uint64) error {
	commits, err := st.Commits(since, "", 0)
	if err != nil {
		return err
	}
	for _, c := range commits {
		fmt.Printf("commit %d by %s at %s (previous root %x)\n", c.Txid, c.Stamp.Source, time.UnixMilli(c.Stamp.Time).UTC().Format(time.RFC3339Nano), c.PrevRoot[:8])
		for _, ch := range c.Changes {
			what := map[byte]string{'s': "string", 'h': "field", 'm': "meta"}[ch.Rec.Kind]
			line := fmt.Sprintf("  %s %s %q", map[byte]string{store.ChangePut: "put", store.ChangeDelete: "del"}[ch.Kind], what, ch.Rec.Key)
			if ch.Rec.Kind == 'h' {
				line += fmt.Sprintf("[%q]", ch.Rec.Field)
			}
			if ch.HasDelta {
				line += fmt.Sprintf(" %+d", ch.Delta)
			}
			if ch.Cause == store.CauseExpiry {
				line += " (expired)"
			}
			if st, ok := ch.PrevStamp(); ok {
				line += fmt.Sprintf("  was by %s", st.Source)
			}
			fmt.Println(line)
		}
	}
	return nil
}
