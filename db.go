// Package vtdb is a crash-safe, single-file key-value database built on a
// copy-on-write Merkle B+tree. Every commit produces a root hash that
// commits to the entire contents of the database.
package vtdb

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

var (
	ErrClosed   = errors.New("vtdb: database is closed")
	ErrReadOnly = errors.New("vtdb: write in a read-only transaction")
	ErrTxDone   = errors.New("vtdb: transaction has already finished")

	ErrEmptyKey      = btree.ErrEmptyKey
	ErrKeyTooLarge   = btree.ErrKeyTooLarge
	ErrValueTooLarge = btree.ErrValueTooLarge
)

// Options configure Open. The zero value is a good default.
type Options struct {
	// PageSize for a new file (default 4096). Existing files keep theirs.
	PageSize int
	// NoSync skips fsync. Only for tests and benchmarks: a crash can lose or
	// corrupt recent commits.
	NoSync bool
	// CachePages is how many pages to keep in memory (default 4096).
	CachePages int
	// KeepRecent is how many recent commits stay readable with ViewAt
	// (default 16, negative for none). Kept in memory only.
	KeepRecent int
}

// DB is an open database file. It is safe for concurrent use: one writer at
// a time, any number of readers, and readers never block the writer.
type DB struct {
	path   string
	file   *os.File
	opts   Options
	ps     int
	unlock func() error

	wmu sync.Mutex // serialises write transactions

	mu      sync.Mutex
	meta    meta
	free    []uint64       // pages safe to reuse now
	pending []pendingFree  // pages freed by recent commits, maybe still visible to readers
	readers map[uint64]int // snapshot txid -> open read transactions
	failed  error          // sticky: set when a write or fsync fails
	closed  bool

	snaps  []Snapshot      // persisted snapshots of the current commit
	pinned map[uint64]bool // pages reachable from persisted snapshots
	held   []uint64        // freed pages that are pinned: reusable once unpinned
	recent []Snapshot      // last KeepRecent commits, in memory

	cache *pageCache
}

type pendingFree struct {
	txid  uint64 // the commit that stopped using these pages
	pages []uint64
}

// Open opens or creates a database file.
func Open(path string, opts *Options) (*DB, error) {
	o := Options{}
	if opts != nil {
		o = *opts
	}
	if o.CachePages <= 0 {
		o.CachePages = 4096
	}
	if o.KeepRecent == 0 {
		o.KeepRecent = 16
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	unlock, err := lockFile(f)
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("vtdb: %s is in use by another process: %w", path, err)
	}
	db := &DB{path: path, file: f, opts: o, unlock: unlock, readers: map[uint64]int{}, pinned: map[uint64]bool{}, cache: newPageCache(o.CachePages)}
	if err := db.load(); err != nil {
		unlock()
		f.Close()
		return nil, err
	}
	return db, nil
}

func (db *DB) load() error {
	info, err := db.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return db.initFile()
	}
	head := make([]byte, metaSize)
	if _, err := db.file.ReadAt(head, 0); err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	m0, err0 := decodeMeta(head)
	// Meta slot 1 sits one page in. If slot 0 is damaged we don't know the page
	// size, so try every legal one; a valid slot 1 must agree with its offset.
	var m1 meta
	err1 := errBadMeta
	for _, ps := range candidatePageSizes(m0, err0) {
		if _, err := db.file.ReadAt(head, int64(ps)); err != nil {
			continue
		}
		if m, err := decodeMeta(head); err == nil && m.pageSize == ps {
			m1, err1 = m, nil
			break
		}
	}
	var m meta
	switch {
	case err0 == nil && err1 == nil:
		m = m0
		if m1.txid > m0.txid {
			m = m1
		}
	case err0 == nil:
		m = m0
	case err1 == nil:
		m = m1
	default:
		return fmt.Errorf("%w: both meta pages are invalid (%v; %v)", ErrCorrupt, err0, err1)
	}
	ps := m.pageSize
	if err0 == nil && err1 == nil && m0.pageSize != m1.pageSize {
		return fmt.Errorf("%w: meta pages disagree on page size", ErrCorrupt)
	}
	if db.opts.PageSize != 0 && db.opts.PageSize != ps {
		return fmt.Errorf("%w: file uses %d, options say %d", ErrPageSize, ps, db.opts.PageSize)
	}
	if int64(m.npages)*int64(ps) > info.Size() {
		return fmt.Errorf("%w: file is shorter than its page count", ErrCorrupt)
	}
	db.ps, db.meta = ps, m
	return db.rebuildFreeList()
}

func candidatePageSizes(m0 meta, err0 error) []int {
	if err0 == nil {
		return []int{m0.pageSize}
	}
	var out []int
	for ps := 256; ps <= 65536; ps *= 2 {
		out = append(out, ps)
	}
	return out
}

func (db *DB) initFile() error {
	ps := db.opts.PageSize
	if ps == 0 {
		ps = 4096
	}
	if ps < 256 || ps > 65536 || ps&(ps-1) != 0 {
		return fmt.Errorf("vtdb: page size must be a power of two between 256 and 65536")
	}
	m := meta{pageSize: ps, npages: 2}
	page := m.encode(ps)
	// Both meta pages in one write: a process killed here leaves an empty
	// file (a new database next time) or a complete one, never a single page.
	if _, err := db.file.WriteAt(append(bytes.Clone(page), page...), 0); err != nil {
		return err
	}
	if !db.opts.NoSync {
		if err := db.file.Sync(); err != nil {
			return err
		}
		if err := syncDir(filepath.Dir(db.path)); err != nil {
			return err
		}
	}
	db.ps, db.meta = ps, m
	return nil
}

// rebuildFreeList finds free pages by walking the tree: every page between
// the meta pages and npages that the root can't reach is free. This needs no
// on-disk free list, so there is nothing extra to keep consistent across
// crashes. The same walk verifies every page's Merkle hash, so a damaged file
// is refused at open instead of returning wrong data later. Retained
// snapshots are walked and verified the same way, and their pages are pinned.
func (db *DB) rebuildFreeList() error {
	t := &btree.Tree{Root: db.meta.root, RootHash: db.meta.rootHash, Store: &readStore{db}}
	st, err := t.Check()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	for p := range st.Pointers {
		if p >= db.meta.npages {
			return fmt.Errorf("%w: page %d past the end of the file", ErrCorrupt, p)
		}
	}
	snaps, err := listSnapshots(t)
	if err != nil {
		return err
	}
	pinned, err := db.pinnedPages(snaps, db.meta.npages)
	if err != nil {
		return err
	}
	db.snaps, db.pinned = snaps, pinned
	db.free, db.held = db.free[:0], db.held[:0]
	for p := uint64(2); p < db.meta.npages; p++ {
		switch {
		case st.Pointers[p]:
		case pinned[p]:
			db.held = append(db.held, p) // only snapshots use it: reusable once they're released
		default:
			db.free = append(db.free, p)
		}
	}
	if db.opts.KeepRecent > 0 {
		db.recent = []Snapshot{{Txid: db.meta.txid, RootHash: db.meta.rootHash, root: db.meta.root}}
	}
	return nil
}

// Close waits for the current write transaction and closes the file.
func (db *DB) Close() error {
	db.wmu.Lock()
	defer db.wmu.Unlock()
	db.mu.Lock()
	if db.closed {
		db.mu.Unlock()
		return nil
	}
	db.closed = true
	db.mu.Unlock()
	err := db.unlock()
	if cerr := db.file.Close(); err == nil {
		err = cerr
	}
	return err
}

// Path returns the file name.
func (db *DB) Path() string { return db.path }

// PageSize returns the file's page size.
func (db *DB) PageSize() int { return db.ps }

// readPage returns a committed page. Returned slices are never modified: a
// reused page id gets a new buffer, so readers can keep the bytes they hold.
func (db *DB) readPage(ptr uint64) ([]byte, error) {
	if b, ok := db.cache.get(ptr); ok {
		return b, nil
	}
	b := make([]byte, db.ps)
	if _, err := db.file.ReadAt(b, int64(ptr)*int64(db.ps)); err != nil {
		return nil, fmt.Errorf("vtdb: read page %d: %w", ptr, err)
	}
	db.cache.put(ptr, b)
	return b, nil
}

// releasePending moves pages freed by commit T to the free list once no open
// reader's snapshot and no recent retained commit is older than T. Pages a
// persisted snapshot still uses are held instead. Called with db.mu held.
func (db *DB) releasePending() {
	oldest := db.meta.txid
	for txid := range db.readers {
		oldest = min(oldest, txid)
	}
	if len(db.recent) > 0 {
		oldest = min(oldest, db.recent[0].Txid)
	}
	keep := db.pending[:0]
	for _, p := range db.pending {
		if p.txid > oldest {
			keep = append(keep, p)
			continue
		}
		for _, pg := range p.pages {
			if db.pinned[pg] {
				db.held = append(db.held, pg)
			} else {
				db.free = append(db.free, pg)
			}
		}
	}
	db.pending = keep
}

// Stats is the result of a full verification.
type Stats struct {
	Txid      uint64
	RootHash  btree.Hash
	Keys      int
	Depth     int
	TreePages int
	FreePages int // free now or once readers finish
	FilePages uint64
	PageSize  int

	Snapshots     int // persisted snapshots, each fully verified
	RetainedPages int // pages only retained snapshots still use
}

// Check verifies the whole database against its latest commit: every page's
// Merkle hash, key order and tree balance, the same for every retained
// snapshot, and that free pages are never used by the tree or a snapshot.
func (db *DB) Check() (Stats, error) {
	var out Stats
	err := db.View(func(tx *Tx) error {
		st, err := tx.tree.Check()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCorrupt, err)
		}
		snaps, err := listSnapshots(tx.tree)
		if err != nil {
			return err
		}
		pinned, err := db.pinnedPages(snaps, tx.meta.npages)
		if err != nil {
			return err
		}
		db.mu.Lock()
		defer db.mu.Unlock()
		current := tx.meta.txid == db.meta.txid
		if current && (len(pinned) != len(db.pinned) || len(snaps) != len(db.snaps)) {
			return fmt.Errorf("%w: in-memory snapshot state disagrees with the file", ErrCorrupt)
		}
		seen := map[uint64]string{}
		add := func(kind string, pages ...uint64) error {
			for _, p := range pages {
				if prev, dup := seen[p]; dup {
					return fmt.Errorf("%w: page %d is %s and %s", ErrCorrupt, p, prev, kind)
				}
				seen[p] = kind
				if p < 2 || p >= db.meta.npages {
					return fmt.Errorf("%w: %s page %d out of range", ErrCorrupt, kind, p)
				}
				if current && st.Pointers[p] {
					return fmt.Errorf("%w: page %d is both %s and in use", ErrCorrupt, p, kind)
				}
			}
			return nil
		}
		if err := add("free", db.free...); err != nil {
			return err
		}
		for _, p := range db.free {
			if pinned[p] {
				return fmt.Errorf("%w: page %d is free but a snapshot uses it", ErrCorrupt, p)
			}
		}
		for _, pf := range db.pending {
			if err := add("pending", pf.pages...); err != nil {
				return err
			}
		}
		if err := add("held", db.held...); err != nil {
			return err
		}
		for _, p := range db.held {
			if !pinned[p] {
				return fmt.Errorf("%w: page %d is held but no snapshot uses it", ErrCorrupt, p)
			}
		}
		retained, free := 0, 0
		for p := range pinned {
			if !st.Pointers[p] {
				retained++
			}
		}
		for p := range seen {
			if !pinned[p] {
				free++
			}
		}
		out = Stats{
			Txid: tx.meta.txid, RootHash: tx.meta.rootHash, Keys: st.Keys, Depth: st.Depth,
			TreePages: st.Pages, FreePages: free, FilePages: db.meta.npages, PageSize: db.ps,
			Snapshots: len(snaps), RetainedPages: retained,
		}
		return nil
	})
	return out, err
}

// readStore lets the btree read committed pages (used at open and by readers).
type readStore struct{ db *DB }

func (s *readStore) PageSize() int                 { return s.db.ps }
func (s *readStore) Read(p uint64) ([]byte, error) { return s.db.readPage(p) }
func (s *readStore) Write([]byte) (uint64, error)  { return 0, ErrReadOnly }
func (s *readStore) Free(uint64)                   {}
