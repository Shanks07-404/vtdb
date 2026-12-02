# VT-DB

A crash-safe, single-file key-value database written from scratch in Go (standard library only), built on a **copy-on-write Merkle B+tree**. Every commit produces one root hash that commits to the entire database, and the file verifies itself every time it is opened.

VT-DB is being built to replace the hosted Redis behind [my portfolio](https://agent-portfolio-jet.vercel.app), and to grow into **a database that defends its own data**: it will check writes before trusting them, prove its history hasn't been edited, and undo a compromised client's writes surgically. That direction comes from my research on data integrity and poisoning in RAG systems. See [Roadmap](#roadmap).

## Status
- **Weeks 1–2, engine:** the B+tree, crash-safe storage on disk, transactions, the integrity checker and the test suite.
- **Week 3, server:** Redis-style types and TTLs on top of the tree, an HTTP `/pipeline` endpoint in the Upstash REST format, bearer token → source id with the source stamped on every value, a compatibility diff against real Redis, and fuzzing of the request path.
- **Next:** the integrity features (signed roots, proofs, commit log, verifiers, quarantine, revert-by-source).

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
| Commands behave like Redis | Scripted + randomized pipelines (≈2,000 pipelines, ≈7,200 commands) against a real Redis 7.0 and VT-DB over HTTP: **0 differences** (`scripts/compat.sh`, also in CI) |
| Type layer matches a reference model, provenance included | Random pipelines with a fake clock, lazy expiry, sweeps and reopens vs an independent Go model: every reply, every stored value, and the source + time stamped on it |
| A pipeline is one transaction | One commit per pipeline (read-only pipelines commit nothing); concurrent readers never see half of one |
| Malformed requests can't crash it or slip through | Fuzzing: the JSON pipeline parser checked against `encoding/json` (accept exactly the same inputs, same output); the whole HTTP handler with random bodies and tokens; the type layer vs the model |
| Space is reclaimed | Rewriting the same keys 300 times keeps the file size flat (freed pages are reused) |

## Design

```
HTTP POST /pipeline        bearer token -> source id, limits, JSON  (server/)
        │
types + TTL                strings, counters, hashes, expiry index, provenance  (store/)
        │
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

### Types on ordered keys
Each Redis key becomes a few tree keys; every value starts with a header saying who wrote it and when.

| Tree key | Value |
|---|---|
| `s\|K` | string value |
| `h\|<len(K), 2 bytes>K F` | one hash field (`HGETALL` is a single prefix scan) |
| `m\|K` | type and expiry |
| `x\|<expiry ms, 8 bytes BE>K` | expiry index, in time order (empty value) |

- **Header:** `[version][len(source)][source][commit time, ms]`. The source is the id the bearer token maps to (`site`, `admin`, …). This is the provenance that revert-by-source will use.
- **No collisions:** the hash key is length-prefixed, so `("ab","c")` and `("a","bc")` can't produce the same tree key, and the scan for `a` never reaches the fields of `ab`.
- **TTL:** reads check the expiry and delete an expired key on the spot (lazy expiry); a background sweeper walks `x|` once a second and deletes what is due, 1,000 keys per transaction. `CheckLayout` verifies that the index and the metadata agree exactly.
- **One clock reading per pipeline**, so every command in it sees the same time.

### HTTP API
`POST /pipeline` with `Authorization: Bearer <token>`, body `[["HINCRBY","k","f",1],["EXPIRE","k",60]]`, reply `[{"result":1},{"result":1}]`. A failing command gives `{"error":"..."}` in its slot, with Redis's exact error text. Supported: `HINCRBY`, `HGETALL`, `HLEN`, `EXPIRE` (with `NX|XX|GT|LT`), `SET` (with `NX|XX`, `EX|PX`, `KEEPTTL`), `INCR`, `GET`, `DEL`, `TTL`, `PING`. Also `GET /healthz`.

- **One pipeline = one transaction:** all of its writes commit together, with one fsync-ordered commit, or none do; nobody sees half of it. As in Redis `MULTI/EXEC`, a command that returns an error changes nothing and the rest still run. (Upstash's `/pipeline` is not atomic, so this is strictly stronger.)
- **Auth:** tokens are compared as SHA-256 digests in constant time against every configured token. `VTDB_TOKENS="token=source,…"`, tokens at least 16 characters.
- **Limits:** body ≤ 64 KB (413 above), ≤ 512 commands, ≤ 64 arguments per command, ≤ 8 KB per argument (400 above); arguments must be strings or numbers (numbers become the string a JavaScript client would send; integer literals are kept exactly). Server timeouts on headers, body, response and idle connections.
- **Run it:** `VTDB_TOKENS="…=site" VTDB_ADDR=127.0.0.1:8079 vtdb serve data.vtdb`. `vtdb dump data.vtdb` shows every key with its type, expiry and who wrote each value.

**Known differences from Redis/Upstash** (on purpose or not yet built):
- `HGETALL` returns fields in sorted order (Redis uses its own internal order; clients read it as a map).
- Size limits, from the page size (4 KB): key ≤ 502 bytes, hash key + field ≤ 508 bytes, value ≤ 2,518 bytes. Redis allows 512 MB.
- `SET … GET / EXAT / PXAT` answer "not supported"; commands outside the list above answer "unknown command".
- JSON strings only (no Upstash base64 encoding mode), so values are UTF-8 text.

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
go test ./...                                # everything
go test -race ./...
VTDB_CRASH_ROUNDS=1000 go test -run Crash .  # the full kill -9 run
scripts/compat.sh                            # diff against a real Redis (starts one, or REDIS_ADDR=host:port)
VTDB_REDIS_ADDR=127.0.0.1:6379 go test ./internal/compat   # same diff, in-process
go test ./internal/btree -run '^$' -fuzz FuzzDecode -fuzztime 60s
go test . -run '^$' -fuzz FuzzOpen -fuzztime 60s
go test ./server -run '^$' -fuzz '^FuzzParsePipeline$' -fuzztime 60s
go test ./server -run '^$' -fuzz '^FuzzHandler$' -fuzztime 60s
go test ./store -run '^$' -fuzz '^FuzzStoreModel$' -fuzztime 60s
go test -run '^$' -bench . . ./server
```
`vtdb-compat` can also diff any Upstash-compatible endpoint against any Redis, so the same tool will check VT-DB against Upstash during shadow mode. It only ever sends the supported commands (plus deliberately unknown `NOPE…` names) and namespaces its keys, so it is safe to point at a Redis that holds other data.

### Bugs the tests found
- Week 1–2: the root hash depended on page ids; recovery couldn't find the backup meta at non-default page sizes; a no-op commit could leak page ids beyond the file end.
- Week 3: the type-layer model test found an engine bug. Pages allocated past the end of the file and freed again in the same transaction (e.g. a key created and deleted in one pipeline) were never written but still counted in the page count, so the next open refused the file as truncated. Fixed in `commit`; regression test `TestFreedTailPagesNotCounted`.

## Honest limits (today)
- **Not fast yet.** Each node is fully decoded and re-encoded on every change. On a 2-core cloud VM without fsync: about 46 µs per single-key commit and 7 µs per point read. A full analytics pipeline from the site (`HINCRBY` ×2 + `EXPIRE`) through the HTTP handler takes about 60 µs without fsync. Fine for the portfolio's load, and the obvious next optimization.
- **`kill -9` is not a power cut.** The operating system still flushes what was written. Power loss is simulated by capturing the file at the riskiest instant and tearing the meta write, but not by a fault-injecting filesystem yet.
- **Opening reads every page** (to rebuild the free list and verify hashes). Simple and safe; slow for very large files, and fine at this scale.
- **The hash depends on tree shape**, so the same data inserted in a different order can produce a different root. History-independent trees (like Dolt's prolly trees) avoid this; that is out of scope for now.
- Single process (an exclusive file lock enforces it), one writer at a time. Read-only pipelines also go through the writer lock (they may delete expired keys); fine at the portfolio's load.
- **Provenance covers values, not deletions yet.** Every stored value carries its source and time; `DEL`s and expirations leave no record until the commit log arrives with the integrity work.
- No per-IP rate limit in the server yet (planned with deployment).

## Roadmap
1. ~~**Server:** HTTP `/pipeline` speaking the subset of the Upstash/Redis REST API my site uses, with TTLs and token auth.~~ Done.
2. **Integrity I:** signed roots, Merkle proofs for any key, a commit log that records which client wrote what.
3. **Integrity II:** write-time verifiers (range, cross-field correlation, consistency with history, protocol consistency), a quarantine for suspicious writes, and revert-by-source.
4. **Deploy** behind the portfolio, in shadow mode first, with an attack evaluation and benchmarks against SQLite and bbolt.

## Credits
Written from scratch. Ideas I learned from and recommend:
- James Smith, *Build Your Own Database From Scratch in Go* (build-your-own.org): copy-on-write B+tree, two-fsync commits.
- cstack, *Let's Build a Simple Database*: page and node layout intuition.
- bbolt: two alternating meta pages in a single-file copy-on-write B+tree (read after writing my own version, for comparison).
- Merkle trees as used by immudb and Dolt, for the integrity design.
- Redis source (`t_string.c`, `expire.c`, `util.c`) for exact command semantics and error text; Upstash REST API docs for the `/pipeline` format.
- Alex Petrov, *Database Internals*; Martin Kleppmann, *Designing Data-Intensive Applications*.
