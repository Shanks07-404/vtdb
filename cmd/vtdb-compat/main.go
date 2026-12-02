// Command vtdb-compat runs the same pipelines against a Redis server and a
// VT-DB (or any Upstash-compatible) endpoint, and prints every reply that
// differs. It exits 1 if there is any difference.
//
//	vtdb-compat -redis 127.0.0.1:6379 -url http://127.0.0.1:8079 -token $TOKEN
package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/Shanks07-404/vtdb/internal/compat"
)

func main() {
	redisAddr := flag.String("redis", "127.0.0.1:6379", "Redis address (RESP)")
	url := flag.String("url", "http://127.0.0.1:8079", "VT-DB base URL (Upstash REST format)")
	token := flag.String("token", os.Getenv("VTDB_COMPAT_TOKEN"), "bearer token for -url (default $VTDB_COMPAT_TOKEN)")
	seeds := flag.Int("seeds", 5, "random runs (seeds 1..n)")
	n := flag.Int("n", 400, "pipelines per random run")
	flag.Parse()
	if *token == "" {
		fmt.Fprintln(os.Stderr, "vtdb-compat: -token or $VTDB_COMPAT_TOKEN is required")
		os.Exit(2)
	}
	rd, err := compat.DialRedis(*redisAddr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vtdb-compat:", err)
		os.Exit(2)
	}
	defer rd.Close()
	prefix := fmt.Sprintf("vtdbcompat:%d:", time.Now().UnixNano())
	steps := compat.Scripted(prefix)
	for s := 1; s <= *seeds; s++ {
		steps = append(steps, compat.Random(prefix, int64(s), *n)...)
	}
	rep, err := compat.Compare(rd, &compat.HTTP{URL: *url, Token: *token}, steps)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vtdb-compat:", err)
		os.Exit(2)
	}
	for _, d := range rep.Diffs {
		fmt.Println(d)
	}
	fmt.Printf("%d pipelines, %d commands, %d differences (a = redis %s, b = %s)\n",
		rep.Pipelines, rep.Commands, len(rep.Diffs), *redisAddr, *url)
	if len(rep.Diffs) > 0 {
		os.Exit(1)
	}
}
