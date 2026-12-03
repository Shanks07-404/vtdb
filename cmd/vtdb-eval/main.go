// Command vtdb-eval runs the attack evaluation and prints a Markdown report.
//
//	go run ./cmd/vtdb-eval > EVALUATION.md
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Shanks07-404/vtdb/internal/eval"
)

func main() {
	seed := flag.Int64("seed", 1, "random seed")
	days := flag.Int("days", 3, "days of honest traffic (attacks run on day 2)")
	visitors := flag.Int("visitors", 600, "visitors per day")
	flag.Parse()
	dir, err := os.MkdirTemp("", "vtdb-eval")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(dir)
	rep, err := eval.Run(eval.Config{Seed: *seed, Days: *days, VisitorsPerDay: *visitors}, dir)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vtdb-eval:", err)
		os.Exit(1)
	}
	fmt.Print(rep.Markdown())
}
