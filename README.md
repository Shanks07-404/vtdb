# VT-DB

A crash-safe, single-file key-value database written from scratch in Go (standard library only), built on a **copy-on-write Merkle B+tree**. Every commit produces one root hash that commits to the entire database, and the file verifies itself every time it is opened.

VT-DB is being built to replace the hosted Redis behind [my portfolio](https://agent-portfolio-jet.vercel.app), and to grow into **a database that defends its own data**: it will check writes before trusting them, prove its history hasn't been edited, and undo a compromised client's writes surgically. That direction comes from my research on data integrity and poisoning in RAG systems. See [Roadmap](#roadmap).

## Status
**Engine foundation done** (weeks 1–2 of the plan): the B+tree, crash-safe storage on disk, transactions, the integrity checker and the test suite. The HTTP server, Redis-compatible commands and the integrity features (verifiers, quarantine, proofs, revert) come next.

## Guarantees and how they're tested

| Guarantee | Evidence |
|---|---|
| A crash never loses an acknowledged commit and never exposes a half-written one | Child process committing in a loop, killed with `SIGKILL` at random moments, reopened and fully checked: **1,000 kills in a row, 58,420 commits, zero failures** (`VTDB_CRASH_ROUNDS=1000 go test -run Crash`) |
| A power cut mid-commit, or a torn meta-page write, falls back to the previous commit | File image captured between "pages written" and "meta switched", with and without a randomly torn meta page: always reopens as exactly the previous commit |
| Any change to any byte of the data is detected | Every byte of a page flipped in turn (two bits each): every single change caught. A damaged file is refused at open. |
| Root hash depends on data, not file layout | Same operations in two databases give the same root; change one value and restore it, and the root is restored |
| Readers see a stable snapshot, never blocked by the writer | Readers verify their snapshot's every hash after 50 full rewrites of the data underneath them |
| Matches a reference model | Thousands of random puts and deletes vs a Go map, with rollbacks and reopens, at page sizes 256 / 512 / 4096 |
| Malformed input can't crash it | Fuzzing: page decoder 5.6 M inputs, whole-file open 2.2 M inputs, no panics (`go test -fuzz`) |
| No data races | Whole suite under `go test -race` |
| Space is reclaimed | Rewriting the same keys 300 times keeps the file size flat (freed pages are reused) |

## Design

```
DB.Update / DB.View        one writer, many lock-free snapshot readers
        │
copy-on-write Merkle B+tree   insert, split, delete, merge, ordered scans
        │
pager                      fixed-size pages, two alternating meta pages, page cache
        │
one file
```

**Pages.** The file is an array of fixed-size pages (4 KB by default). Pages 0 and 1 are meta pages; everything else is a tree node.

**Copy-on-write.** A change never overwrites a live page. It writes new copies of the leaf-to-root path and frees the old ones, so the previous version of the tree stays intact until the new one is durable.

**Commit = two fsyncs.**
1. Write all new pages, then `fsync`.
2. Write the meta page for commit *N* into slot *N mod 2* (the slot the previous commit didn't use), then `fsync`.

At open, the valid meta (magic + CRC32C) with the highest commit number wins. A crash at any point leaves either the old or the new tree, never a mix, and no write-ahead log is needed.

**Merkle hashes.** Each internal node stores, next to every child pointer, the SHA-256 of that child's content. The hash covers keys, values and child hashes but not page numbers, so it depends on the data and the tree's shape, not on where pages happen to sit in the file. The root hash goes into the meta page. Pages are also canonically encoded (unused bytes must be zero), so no byte can change unnoticed.

**Free pages by reachability.** There is no on-disk free list to keep consistent across crashes. At open, VT-DB walks the tree from the root, verifying every hash on the way, and everything the root can't reach is free. Pages freed by a commit are reused only once no open reader's snapshot can still see them.

**Single writer, snapshot readers.** Writers are serialized. A reader holds a root and sees that version for its whole life, without locks.

### File format
- Meta page: magic `VTDB\0\1\0\0`, page size, commit number, root page, root hash, page count, CRC32C.
- Node page: type, version, key count; for internal nodes, `(child page, child hash)` per entry; then record offsets and `(klen, vlen, key, value)` records.
- Limits: key ≤ page/8 (512 B at 4 KB pages), value ≤ ¾ page − max key (2.5 KB at 4 KB pages).

## Use

```go
db, err := vtdb.Open("data.vtdb", nil)
defer db.Close()

err = db.Update(func(tx *vtdb.Tx) error {
    return tx.Put([]byte("hello"), []byte("world"))
})

err = db.View(func(tx *vtdb.Tx) error {
    v, ok, err := tx.Get([]byte("hello"))
    fmt.Printf("%s %v %x\n", v, ok, tx.RootHash())
    return err
})

stats, err := db.Check() // verify every page hash and the free list
```

Command line:
```
go build ./cmd/vtdb
vtdb put data.vtdb hello world
vtdb get data.vtdb hello
vtdb scan data.vtdb [prefix]
vtdb check data.vtdb   # ok: 1 keys, 1 pages verified, root b8b8… (commit 1)
vtdb stat data.vtdb
```

## Tests
```
go test ./...                                # everything, ~2 s
go test -race ./...
VTDB_CRASH_ROUNDS=1000 go test -run Crash .  # the full kill -9 run
go test ./internal/btree -run '^$' -fuzz FuzzDecode -fuzztime 60s
go test . -run '^$' -fuzz FuzzOpen -fuzztime 60s
go test -run '^$' -bench . .
```

## Honest limits (today)
- **Not fast yet.** Each node is fully decoded and re-encoded on every change. On a 2-core cloud VM without fsync: about 46 µs per single-key commit and 7 µs per point read. Fine for the portfolio's load, and the obvious next optimization.
- **`kill -9` is not a power cut.** The operating system still flushes what was written. Power loss is simulated by capturing the file at the riskiest instant and tearing the meta write, but not by a fault-injecting filesystem yet.
- **Opening reads every page** (to rebuild the free list and verify hashes). Simple and safe; slow for very large files, and fine at this scale.
- **The hash depends on tree shape**, so the same data inserted in a different order can produce a different root. History-independent trees (like Dolt's prolly trees) avoid this; that is out of scope for now.
- Single process (an exclusive file lock enforces it), one writer at a time.

## Roadmap
1. **Server:** HTTP `/pipeline` speaking the subset of the Upstash/Redis REST API my site uses (`HINCRBY`, `HGETALL`, `HLEN`, `EXPIRE`, `SET … EX NX`, `INCR`), with TTLs and token auth.
2. **Integrity I:** signed roots, Merkle proofs for any key, a commit log that records which client wrote what.
3. **Integrity II:** write-time verifiers (range, cross-field correlation, consistency with history, protocol consistency), a quarantine for suspicious writes, and revert-by-source.
4. **Deploy** behind the portfolio, in shadow mode first, with an attack evaluation and benchmarks against SQLite and bbolt.

## Credits
Written from scratch. Ideas I learned from and recommend:
- James Smith, *Build Your Own Database From Scratch in Go* (build-your-own.org): copy-on-write B+tree, two-fsync commits.
- cstack, *Let's Build a Simple Database*: page and node layout intuition.
- bbolt: two alternating meta pages in a single-file copy-on-write B+tree (read after writing my own version, for comparison).
- Merkle trees as used by immudb and Dolt, for the integrity design.
- Alex Petrov, *Database Internals*; Martin Kleppmann, *Designing Data-Intensive Applications*.
