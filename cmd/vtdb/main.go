// Command vtdb inspects and edits a VT-DB file.
//
//	vtdb check <file>             verify every page hash and the free list
//	vtdb stat  <file>             commit, root hash, sizes
//	vtdb get   <file> <key>
//	vtdb put   <file> <key> <value>
//	vtdb del   <file> <key>
//	vtdb scan  <file> [prefix]
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/Shanks07-404/vtdb"
)

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  vtdb check <file>
  vtdb stat  <file>
  vtdb get   <file> <key>
  vtdb put   <file> <key> <value>
  vtdb del   <file> <key>
  vtdb scan  <file> [prefix]`)
	os.Exit(2)
}

func main() {
	if len(os.Args) < 3 {
		usage()
	}
	cmd, path, args := os.Args[1], os.Args[2], os.Args[3:]
	if cmd != "put" {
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
	default:
		usage()
	}
	if err != nil {
		fail(err)
	}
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
