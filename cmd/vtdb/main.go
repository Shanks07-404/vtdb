// Command vtdb inspects and edits a VT-DB file.
//
//	vtdb check <file>             verify every page hash and the free list
//	vtdb stat  <file>             commit, root hash, sizes
//	vtdb get   <file> <key>
//	vtdb put   <file> <key> <value>
//	vtdb del   <file> <key>
//	vtdb scan  <file> [prefix]
//	vtdb dump  <file>             decoded keys, types, expiry and who wrote each value
//	vtdb log   <file> [since]     the commit log: who changed what, with counter deltas
//	vtdb serve <file>             HTTP server (env: VTDB_ADDR, VTDB_TOKENS, VTDB_SIGNING_KEY_FILE, VTDB_ADMIN_SOURCES, VTDB_VERIFY)
//	vtdb keygen <keyfile>         new Ed25519 signing key; prints the public key
//	vtdb verify [-pub HEX] <bundle.json>       check a /proof bundle offline
//	vtdb audit  [-pub HEX] -url URL <dir>      check the server against published roots; add new ones
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/attest"
	"github.com/Shanks07-404/vtdb/server"
	"github.com/Shanks07-404/vtdb/store"
	"github.com/Shanks07-404/vtdb/verify"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  vtdb check <file>
  vtdb stat  <file>
  vtdb get   <file> <key>
  vtdb put   <file> <key> <value>
  vtdb del   <file> <key>
  vtdb scan  <file> [prefix]
  vtdb dump  <file>
  vtdb log   <file> [since]
  vtdb serve <file>    env: VTDB_TOKENS="token=source,..." (required), VTDB_ADDR (default 127.0.0.1:8079),
                       VTDB_SIGNING_KEY_FILE (enables /root, /roots, /proof), VTDB_ADMIN_SOURCES (default admin),
                       VTDB_VERIFY=portfolio (write verification), VTDB_VERIFY_EXEMPT (default admin,migration),
                       VTDB_PROJECTS, VTDB_COMPANIES (allowed ids, comma-separated)
  vtdb keygen <keyfile>
  vtdb verify [-pub HEX] <bundle.json | ->
  vtdb audit  [-pub HEX] -url URL <dir>`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "verify":
		err = verifyBundle(os.Args[2:])
	case "audit":
		err = audit(os.Args[2:])
	default:
		fileCommand()
		return
	}
	if err != nil {
		fail(err)
	}
}

func fileCommand() {
	if len(os.Args) < 3 {
		usage()
	}
	cmd, path, args := os.Args[1], os.Args[2], os.Args[3:]
	if cmd != "put" && cmd != "serve" {
		if _, err := os.Stat(path); err != nil {
			fail(err)
		}
	}
	db, err := vtdb.Open(path, nil)
	if err != nil {
		fail(err)
	}
	defer db.Close()
	switch cmd {
	case "check", "stat":
		st, err := db.Check()
		if err != nil {
			fail(err)
		}
		if cmd == "check" {
			fmt.Printf("ok: %d keys, %d pages verified, root %x (commit %d)\n", st.Keys, st.TreePages, st.RootHash, st.Txid)
			return
		}
		fmt.Printf("commit     %d\nroot hash  %x\nkeys       %d\ntree depth %d\npages      %d tree, %d free, %d total (%d bytes each)\n",
			st.Txid, st.RootHash, st.Keys, st.Depth, st.TreePages, st.FreePages, st.FilePages, st.PageSize)
	case "get":
		need(args, 1)
		err = db.View(func(tx *vtdb.Tx) error {
			v, ok, err := tx.Get([]byte(args[0]))
			if err != nil {
				return err
			}
			if !ok {
				return errors.New("not found")
			}
			fmt.Println(string(v))
			return nil
		})
	case "put":
		need(args, 2)
		err = db.Update(func(tx *vtdb.Tx) error { return tx.Put([]byte(args[0]), []byte(args[1])) })
	case "del":
		need(args, 1)
		err = db.Update(func(tx *vtdb.Tx) error {
			ok, err := tx.Delete([]byte(args[0]))
			if err == nil && !ok {
				err = errors.New("not found")
			}
			return err
		})
	case "scan":
		var prefix []byte
		if len(args) > 0 {
			prefix = []byte(args[0])
		}
		err = db.View(func(tx *vtdb.Tx) error {
			return tx.ScanPrefix(prefix, func(k, v []byte) bool {
				fmt.Printf("%s\t%s\n", k, v)
				return true
			})
		})
	case "dump":
		err = dump(store.New(db, nil))
	case "log":
		var since uint64
		if len(args) > 0 {
			if since, err = strconv.ParseUint(args[0], 10, 64); err != nil {
				usage()
			}
		}
		err = printLog(store.New(db, nil), since)
	case "serve":
		err = serve(db)
	default:
		usage()
	}
	if err != nil {
		fail(err)
	}
}

func dump(st *store.Store) error {
	if err := st.CheckLayout(); err != nil {
		return err
	}
	stamp := func(s store.Stamp) string {
		return fmt.Sprintf("by %s at %s", s.Source, time.UnixMilli(s.Time).UTC().Format(time.RFC3339Nano))
	}
	return st.Records(func(r store.Record) bool {
		switch r.Kind {
		case 'm':
			exp := "no expiry"
			if r.Exp != 0 {
				exp = "expires " + time.UnixMilli(r.Exp).UTC().Format(time.RFC3339Nano)
			}
			fmt.Printf("%q\t%s, %s, %s\n", r.Key, store.TypeName(r.Type), exp, stamp(r.Stamp))
		case 's':
			fmt.Printf("%q\t= %q  %s\n", r.Key, r.Value, stamp(r.Stamp))
		case 'h':
			fmt.Printf("%q\t[%q] = %q  %s\n", r.Key, r.Field, r.Value, stamp(r.Stamp))
		}
		// commit log ('c') and expiry index ('x') entries: see `vtdb log`
		return true
	})
}

func serve(db *vtdb.DB) error {
	tokens, err := server.ParseTokens(os.Getenv("VTDB_TOKENS"))
	if err != nil {
		return err
	}
	addr := os.Getenv("VTDB_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8079"
	}
	opts := &store.Options{Logf: log.Printf}
	switch v := os.Getenv("VTDB_VERIFY"); v {
	case "", "off":
		log.Printf("vtdb: write verification off (VTDB_VERIFY=portfolio to enable)")
	case "portfolio":
		exempt := []string{"admin", "migration"}
		if e := os.Getenv("VTDB_VERIFY_EXEMPT"); e != "" {
			exempt = strings.Split(e, ",")
		}
		cfg := verify.PortfolioConfig{}
		if l := os.Getenv("VTDB_PROJECTS"); l != "" {
			cfg.Projects = strings.Split(l, ",")
		}
		if l := os.Getenv("VTDB_COMPANIES"); l != "" {
			cfg.Companies = strings.Split(l, ",")
		}
		opts.Policy = verify.NewPortfolioPolicy(cfg, exempt...)
		log.Printf("vtdb: verifying writes (%s); exempt: %s", strings.Join(opts.Policy.Names(), ", "), strings.Join(exempt, ", "))
	default:
		return fmt.Errorf("VTDB_VERIFY=%q: only \"portfolio\" or \"off\"", v)
	}
	st := store.New(db, opts)
	h, err := server.New(st, tokens, server.DefaultLimits)
	if err != nil {
		return err
	}
	if path := os.Getenv("VTDB_SIGNING_KEY_FILE"); path != "" {
		key, err := attest.LoadKey(path)
		if err != nil {
			return err
		}
		h.SetSigner(key)
		log.Printf("vtdb: signing roots with key %s", attest.KeyID(key.Public().(ed25519.PublicKey)))
	} else {
		log.Printf("vtdb: VTDB_SIGNING_KEY_FILE not set: /root, /roots and /proof are disabled")
	}
	if a := os.Getenv("VTDB_ADMIN_SOURCES"); a != "" {
		h.SetAdmins(strings.Split(a, ",")...)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	sweepCtx, stopSweep := context.WithCancel(context.Background())
	swept := make(chan struct{})
	go func() { st.RunSweeper(sweepCtx, time.Second); close(swept) }()
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Printf("vtdb: serving %s on http://%s (%d tokens)", db.Path(), addr, len(tokens))
	select {
	case err = <-errc:
	case <-ctx.Done():
		log.Printf("vtdb: shutting down")
		shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		err = srv.Shutdown(shut)
		cancel()
	}
	stopSweep()
	<-swept
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

func need(args []string, n int) {
	if len(args) < n {
		usage()
	}
}

func fail(err error) {
	msg := err.Error()
	if !strings.HasPrefix(msg, "vtdb:") {
		msg = "vtdb: " + msg
	}
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}
