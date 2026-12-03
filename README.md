# VT-DB

A crash-safe, single-file key-value database written from scratch in Go (standard library only), built on a **copy-on-write Merkle B+tree**. Every commit produces one root hash that commits to the entire database, and the file verifies itself every time it is opened.

VT-DB is being built to replace the hosted Redis behind [my portfolio](https://agent-portfolio-jet.vercel.app), and to grow into **a database that defends its own data**: it will check writes before trusting them, prove its history hasn't been edited, and undo a compromised client's writes surgically. That direction comes from my research on data integrity and poisoning in RAG systems. See [Roadmap](#roadmap).

## Status
- **Weeks 1–2, engine:** the B+tree, crash-safe storage on disk, transactions, the integrity checker and the test suite.
- **Week 3, server:** Redis-style types and TTLs on top of the tree, an HTTP `/pipeline` endpoint in the Upstash REST format, bearer token → source id with the source stamped on every value, a compatibility diff against real Redis, and fuzzing of the request path.
- **Week 4, integrity I:** a commit log of every change (who, what it was before, counter deltas), retained daily snapshots, Merkle proofs of presence and absence for any key at any retained commit, Ed25519-signed roots, offline verification (`vtdb verify`), and a daily public roots log with rollback/edit detection (`vtdb audit`).
- **Week 5, integrity II:** write-time verifiers (schema/range, cross-field correlation, history, protocol), a quarantine for writes they don't trust, revert-by-source by replaying the commit log without one client, and an attack evaluation ([EVALUATION.md](EVALUATION.md)).
- **Next:** deploy behind the portfolio (shadow mode, then cutover) and benchmarks.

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
| Space is reclaimed | Rewriting the same keys 300 times keeps the file size flat (freed pages are reused); releasing snapshots gives their pages back |
| A proof never verifies a wrong answer | Every single-bit change on a proof path rejected; proofs for one key never pass as another's; fuzzing with node splices, reorders, flag flips and key/value/hash edits; every single-byte change to a signed JSON bundle (7,672) either rejected or still proving the truth about the key it names |
| History can't be changed quietly | Against published roots: a history rebuilt with one value changed, a rollback to an older file, and a different root at a published commit number are all caught; old but valid pages spliced into the file are refused at open; a write that bypasses the commit log fails the log replay check |
| Retained snapshots stay intact | Random writes with snapshots retained and released at random, reopens, crashes (snapshot changes inside the kill -9 run): every snapshot keeps its exact content and root; a damaged page only a snapshot uses is refused at open; a reader on a released snapshot keeps its pages |
| Honest traffic isn't flagged | 30,872 simulated site write pipelines (3 days × 600 visitors, following the site's real analytics code): **0 false positives** |
| Attacks are caught | Malformed fields, protocol abuse and writes into past days: **100%**; spoofed CV downloads **90%**, spoofed email clicks **75%**, a bot flood on the site's own token **80%** (the rest is the floor the rate check lets through by design). Full table, including what isn't caught: [EVALUATION.md](EVALUATION.md) |
| Revert removes exactly one client's writes | After a leaked second token wrote valid-looking data for a day, `revert` left the store equal, field for field, to a run that never saw it: **100% of the attack removed, 100% of honest counts kept**. Property test: in 44 random runs of interleaved honest and attacker traffic (increments, resets, deletes, expiries), the reverted store equals the honest-only store exactly |
| Quarantined writes are invisible until approved | Tests over the store and HTTP: not readable, approve applies them as their original source, discard drops them, a cap stops a flood from filling the disk |
| The commit log explains the data exactly | Replaying the whole log from empty reproduces every stored record byte for byte (`CheckLog`), and per-source counter deltas from the log match the model, across all model and fuzz runs |

## Design

```
HTTP POST /pipeline        bearer token -> source id, limits, JSON  (server/)
        │
verifiers                  accept | quarantine | reject, inside the write transaction  (verify/)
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
- **Run it:** `vtdb keygen key.hex`, then `VTDB_TOKENS="…=site,…=admin" VTDB_SIGNING_KEY_FILE=key.hex VTDB_VERIFY=portfolio VTDB_ADDR=127.0.0.1:8079 vtdb serve data.vtdb`. `vtdb dump data.vtdb` shows every key with its type, expiry and who wrote each value; `vtdb log data.vtdb` the commit log.

**Known differences from Redis/Upstash** (on purpose or not yet built):
- `HGETALL` returns fields in sorted order (Redis uses its own internal order; clients read it as a map).
- Size limits, from the page size (4 KB): key ≤ 502 bytes, hash key + field ≤ 508 bytes, value ≤ 2,518 bytes. Redis allows 512 MB.
- `SET … GET / EXAT / PXAT` answer "not supported"; commands outside the list above answer "unknown command".
- JSON strings only (no Upstash base64 encoding mode), so values are UTF-8 text.

### Integrity: commit log, snapshots, proofs, signed roots
- **Commit log** (`c|<txid><seq>`, in the same tree, so it commits atomically with the data and is covered by the root hash): for each commit, its source, time and previous root, and for every record it changed (string, hash field, metadata) whether it was a put or a delete, the previous value (which carries who wrote it), and the counter delta for `INCR`/`HINCRBY`. Deletions of expired keys are marked as expiry, and the sweeper's commits have source `system:expiry` (clients can't use `system:` ids). `vtdb log` prints it; `GET /commits` serves it to admin sources.
- **Retained snapshots.** The first changing commit of each UTC day retains the previous day's final state; snapshots older than 400 days are released. They are stored in the tree under reserved keys (so the list is crash-safe and hashed), their pages are never reused, and every retained tree is hash-verified at open. The last 16 commits are also kept in memory for short-range reads.
- **Proofs.** A proof is the path of nodes a lookup takes, root to leaf (internal nodes carry their children's hashes). The verifier recomputes every hash, re-does the lookup's routing and checks each node's key ranges, so the same proof shows presence (with the value) or absence. A key proof pairs the key's metadata with its value and checks they agree, and it says who wrote each one.
- **Signed roots.** Ed25519 over `"vtdb-root-v1\n" ‖ txid ‖ root hash ‖ time`: "at this time, this commit with this root was the current state". `GET /root` (public), `GET /roots` (public: current + retained daily roots), `GET /proof?key=K[&field=F][&txid=N]` (any token: signed proof bundle). `vtdb keygen` makes a key; `VTDB_SIGNING_KEY_FILE` enables signing.
- **Offline check.** `vtdb verify -pub <key> bundle.json` checks the signature against a pinned public key, both Merkle proofs and their consistency, with no access to the server.
- **Public roots log.** A daily GitHub Action (`.github/workflows/roots.yml`, active once the server is deployed) runs `vtdb audit`: it fetches `/roots`, verifies every signature, fails if the server rolled back past a published commit or now reports a different root for one, and commits new daily roots to the `roots-log` branch. Any proof against a published root either verifies or exposes the edit.

### Write verification, quarantine, revert
- **Verifiers** (`verify/`) run inside the write transaction on every pipeline from a non-exempt source (`admin` and `migration` are exempt), against the state before it. The strictest verdict wins. The portfolio policy (`VTDB_VERIFY=portfolio`) encodes exactly what the site's `/api/t` sends, and maps to the four modules of my RAG data-integrity paper:
  1. **schema** (range validation): known field names only (the site's closed zod schema), increments of exactly 1 (dwell: 0–30 min), ≤ 100 per pipeline, today's day key only, the site's cap on open-ended fields. Malformed → reject; another day → quarantine.
  2. **correlation** (cross-field): after the write, CV downloads and email clicks ≤ 0.25 per visit (+5), opens ≤ 20 per visit, dwell needs opens of that module. Only pipelines that touch a violated relation are quarantined.
  3. **history**: each source's write rate per minute against mean + 6 sd of its own accepted rate over the last hour (floor 60/min). The baseline learns only from minutes in which nothing was refused, so a flood can't raise its own limit.
  4. **protocol**: the pipeline must have a shape the site's code produces (`HINCRBY` × n + one `EXPIRE` of 400 days on the same key, with each event's fields together; or the rate-limit pair). Destructive commands on analytics keys → reject; other shapes → quarantine.
- **Quarantine** (`q|<id>`): the pipeline is stored aside and not applied, so reads can't see it; the client gets `{"error":"VTDB QUARANTINED q<id>: …"}` per command (the site ignores per-command errors on analytics writes). `GET /quarantine`, `POST /quarantine/{id}/approve` (applied as a normal commit by its original source, approver recorded) or `/discard`. Rejections are recorded too, up to a cap (10,000), past which nothing more is stored.
- **Revert by source** (`POST /revert {"source", "since" | "sinceTime", "dryRun"}`): every record the source changed is **replayed from the commit log without that source**: from its value before the source's first change, everyone else's changes are applied again in order (increments add, sets take their logged value, deletes delete). Counters lose exactly the source's increments, honest writes in between are kept, values the source set or deleted come back with their original writer. Keys are repaired as a whole (metadata and expiry index in step), the revert is one logged, signed commit, and the source's pending quarantine is discarded. A dry run returns the exact plan.
- `GET /metrics` (admin): per-verifier checks, quarantines, rejects and latency; quarantine counts by status.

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
go test ./internal/btree -run '^$' -fuzz '^FuzzVerifyProof$' -fuzztime 60s
go test ./attest -run '^$' -fuzz '^FuzzBundle$' -fuzztime 60s
go test ./verify -run '^$' -fuzz '^FuzzPolicy$' -fuzztime 60s
VTDB_EVAL=1 go test -v -run TestEvaluation ./internal/eval   # attack evaluation with pass bars
go run ./cmd/vtdb-eval > EVALUATION.md                         # full report
go test -run '^$' -bench . . ./server
```
`vtdb-compat` can also diff any Upstash-compatible endpoint against any Redis, so the same tool will check VT-DB against Upstash during shadow mode. It only ever sends the supported commands (plus deliberately unknown `NOPE…` names) and namespaces its keys, so it is safe to point at a Redis that holds other data.

### Bugs the tests found
- Week 5: the attack evaluation found two bugs. (1) The daily-snapshot rule read the time of a commit that stored only a quarantine record as "long ago" and took a new snapshot on the next commit, every time: thousands a day under a flood, each re-verified on every commit. Every commit that stores something now records its time (`t|`), and there is at most one snapshot per UTC day; regression test `TestQuarantineDoesNotMultiplySnapshots`. (2) The history verifier learned a flood into its own baseline (first from all attempts, then from the part let through under the floor), so its limit crept up minute by minute; regression test `TestHistoryFloodDoesNotRaiseItsOwnLimit`. The revert property test also showed that per-record "conflict" rules can contradict each other across a key, which led to the replay design.
- Week 4: the store model test (commit-log entries are large values) found a **B+tree bug from week 1**: an internal entry's key is its child's first key, so deleting a child's first key can replace a separator with a longer one and grow the parent past a page (a panic on delete). Fixed by splitting the oversized node on the way up, as insert does; regression test `TestModelVariableKeyLengths` (keys of every length, many deletes) reproduces the panic on the old code. The snapshot model test found that after a reopen, pages used only by snapshots weren't tracked, so releasing that snapshot leaked them until the next open (fixed). A daily-snapshot policy bug (retaining a mid-day state on the very first day) was caught by the tamper tests (fixed: the base commit's own logged time decides).
- Week 1–2: the root hash depended on page ids; recovery couldn't find the backup meta at non-default page sizes; a no-op commit could leak page ids beyond the file end.
- Week 3: the type-layer model test found an engine bug. Pages allocated past the end of the file and freed again in the same transaction (e.g. a key created and deleted in one pipeline) were never written but still counted in the page count, so the next open refused the file as truncated. Fixed in `commit`; regression test `TestFreedTailPagesNotCounted`.

## Honest limits (today)
- **Not fast yet.** Each node is fully decoded and re-encoded on every change. On a 2-core cloud VM without fsync: about 46 µs per single-key commit and 7 µs per point read. A full analytics pipeline from the site (`HINCRBY` ×2 + `EXPIRE`) through the HTTP handler takes about 60 µs without fsync without the commit log, and about 280–330 µs with it (week 4): each pipeline now also writes four log records and reads every previous value, and all of it goes through full node decode/encode and SHA-256. Fine for the portfolio's few requests a second; avoiding full node re-encoding is the obvious optimization.
- **`kill -9` is not a power cut.** The operating system still flushes what was written. Power loss is simulated by capturing the file at the riskiest instant and tearing the meta write, but not by a fault-injecting filesystem yet.
- **Opening reads every page** (to rebuild the free list and verify hashes). Simple and safe; slow for very large files, and fine at this scale.
- **The hash depends on tree shape**, so the same data inserted in a different order can produce a different root. History-independent trees (like Dolt's prolly trees) avoid this; that is out of scope for now.
- Single process (an exclusive file lock enforces it), one writer at a time. Read-only pipelines also go through the writer lock (they may delete expired keys); fine at the portfolio's load.
- **The signing key sits on the server.** Whoever controls the server can sign a new root for a new commit; what they can't do is change a root already published in the public log. Proofs exist only for retained commits (daily snapshots + recent commits), and consistency between two retained commits is shown by the commit log, not by a cryptographic append-only proof (as in immudb's linear proofs).
- **Proofs are per key or per hash field**, not for ranges (no proof of a whole `HGETALL`).
- **The commit log is never pruned yet.** Every change is kept (small at the portfolio's volume), and revert reaches as far back as the log does.
- **What the verifiers don't catch** (see [EVALUATION.md](EVALUATION.md)): a slow drip that stays inside the ratio bounds (one fake CV every 20 min: 13% caught), the first part of a spoofing run before a bound is crossed, and valid-looking writes at a normal pace from a token the policy trusts. The last is what revert-by-source is for, if the attacker's token is its own source; writes made with the site's own token can be quarantined but not separated by source.
- **Revert can't repair honest writes that depended on the attack** (the limit Ammann, Jajodia and Liu describe for recovery from malicious transactions): e.g. an honest `EXPIRE` that succeeded only because the attacker had created the key. Such keys are replayed as best they can be; a key that would end up inconsistent is left alone and reported.
- **The verifiers are specific to the portfolio's analytics schema**, and the history baseline is kept in memory (after a restart the floor applies until it rebuilds). The evaluation uses simulated traffic modeled on the site's code, not real logs; shadow mode in week 6 is the real-data check.
- No per-IP rate limit in the server yet (planned with deployment).

## Roadmap
1. ~~**Server:** HTTP `/pipeline` speaking the subset of the Upstash/Redis REST API my site uses, with TTLs and token auth.~~ Done.
2. ~~**Integrity I:** signed roots, Merkle proofs for any key, a commit log that records which client wrote what.~~ Done.
3. ~~**Integrity II:** write-time verifiers (range, cross-field correlation, consistency with history, protocol consistency), a quarantine for suspicious writes, and revert-by-source.~~ Done.
4. **Deploy** behind the portfolio, in shadow mode first, with an attack evaluation and benchmarks against SQLite and bbolt.

## Credits
Written from scratch. Ideas I learned from and recommend:
- James Smith, *Build Your Own Database From Scratch in Go* (build-your-own.org): copy-on-write B+tree, two-fsync commits.
- cstack, *Let's Build a Simple Database*: page and node layout intuition.
- bbolt: two alternating meta pages in a single-file copy-on-write B+tree (read after writing my own version, for comparison).
- Merkle trees as used by immudb and Dolt, for the integrity design; immudb's state proofs are the closest prior art for the proofs here.
- P. Ammann, S. Jajodia, P. Liu, "Recovery from Malicious Transactions," IEEE TKDE 14(5), 2002: restoring only the damaged part of a database after malicious but committed transactions; revert-by-source is a log-replay form of that idea, scoped to one client.
- Certificate Transparency (RFC 6962): publishing signed tree heads so history can't be rewritten unnoticed is the idea behind the public roots log.
- Redis source (`t_string.c`, `expire.c`, `util.c`) for exact command semantics and error text; Upstash REST API docs for the `/pipeline` format.
- Alex Petrov, *Database Internals*; Martin Kleppmann, *Designing Data-Intensive Applications*.
