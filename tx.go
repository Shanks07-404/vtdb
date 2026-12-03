package vtdb

import (
	"bytes"
	"fmt"
	"time"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

// testHookBeforeMeta lets tests capture the file at the most dangerous point
// of a commit: new pages written, meta not yet switched.
var testHookBeforeMeta func(db *DB)

// Tx is a transaction. Read transactions see the snapshot taken when they
// started, for their whole life. A write transaction sees its own changes.
type Tx struct {
	db       *DB
	meta     meta // snapshot this transaction started from
	writable bool
	done     bool
	tree     *btree.Tree

	// write transactions only
	npages uint64
	dirty  map[uint64][]byte // pages written by this transaction
	reuse  []uint64          // pages allocated and freed again inside this transaction
	taken  []uint64          // pages taken from db.free (returned on rollback)
	freed  []uint64          // committed pages this transaction stopped using

	snapsChanged bool // RetainBase or Release was called
}

// View runs fn in a read transaction.
func (db *DB) View(fn func(tx *Tx) error) error {
	tx, err := db.beginRead()
	if err != nil {
		return err
	}
	defer tx.endRead()
	return fn(tx)
}

// Update runs fn in a write transaction and commits if fn returns nil. If fn
// returns an error or panics, every change is discarded.
func (db *DB) Update(fn func(tx *Tx) error) (err error) {
	db.wmu.Lock()
	defer db.wmu.Unlock()
	tx, err := db.beginWrite()
	if err != nil {
		return err
	}
	defer func() {
		if r := recover(); r != nil {
			tx.rollback()
			panic(r)
		}
	}()
	if err := fn(tx); err != nil {
		tx.rollback()
		return err
	}
	return tx.commit()
}

func (db *DB) beginRead() (*Tx, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil, ErrClosed
	}
	tx := &Tx{db: db, meta: db.meta}
	db.readers[tx.meta.txid]++
	tx.tree = &btree.Tree{Root: tx.meta.root, RootHash: tx.meta.rootHash, Store: &readStore{db}}
	return tx, nil
}

func (tx *Tx) endRead() {
	db := tx.db
	db.mu.Lock()
	defer db.mu.Unlock()
	tx.done = true
	if db.readers[tx.meta.txid]--; db.readers[tx.meta.txid] == 0 {
		delete(db.readers, tx.meta.txid)
	}
	db.releasePending()
}

func (db *DB) beginWrite() (*Tx, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if db.closed {
		return nil, ErrClosed
	}
	if db.failed != nil {
		return nil, fmt.Errorf("vtdb: an earlier write failed, reopen the database: %w", db.failed)
	}
	db.releasePending()
	tx := &Tx{db: db, meta: db.meta, writable: true, npages: db.meta.npages, dirty: map[uint64][]byte{}}
	tx.tree = &btree.Tree{Root: tx.meta.root, RootHash: tx.meta.rootHash, Store: tx}
	return tx, nil
}

// btree.Store for write transactions.

func (tx *Tx) PageSize() int { return tx.db.ps }

func (tx *Tx) Read(ptr uint64) ([]byte, error) {
	if b, ok := tx.dirty[ptr]; ok {
		return b, nil
	}
	return tx.db.readPage(ptr)
}

func (tx *Tx) Write(page []byte) (uint64, error) {
	var ptr uint64
	switch {
	case len(tx.reuse) > 0:
		ptr = tx.reuse[len(tx.reuse)-1]
		tx.reuse = tx.reuse[:len(tx.reuse)-1]
	default:
		db := tx.db
		db.mu.Lock()
		if n := len(db.free); n > 0 {
			ptr = db.free[n-1]
			db.free = db.free[:n-1]
			tx.taken = append(tx.taken, ptr)
		}
		db.mu.Unlock()
		if ptr == 0 {
			ptr = tx.npages
			tx.npages++
		}
	}
	tx.dirty[ptr] = page
	return ptr, nil
}

func (tx *Tx) Free(ptr uint64) {
	if _, ok := tx.dirty[ptr]; ok {
		// Never committed, so nobody else can see it: reuse it right away.
		delete(tx.dirty, ptr)
		tx.reuse = append(tx.reuse, ptr)
		return
	}
	tx.freed = append(tx.freed, ptr)
}

func (tx *Tx) rollback() {
	db := tx.db
	db.mu.Lock()
	defer db.mu.Unlock()
	tx.done = true
	db.free = append(db.free, tx.taken...)
}

// commit makes the transaction durable in two fsync-ordered steps:
//  1. write every new page, fsync;
//  2. write the meta page for txid+1 into the slot the previous commit
//     didn't use, fsync.
//
// A crash before step 2 completes leaves the previous meta in charge, and
// none of its pages were touched: new pages only go to free or fresh ids.
func (tx *Tx) commit() error {
	db := tx.db
	tx.done = true
	if len(tx.dirty) == 0 && len(tx.freed) == 0 {
		// Nothing to commit (e.g. a key added and removed again). Pages taken
		// from the free list go back; pages past the end of the file are dropped.
		db.mu.Lock()
		db.free = append(db.free, tx.taken...)
		db.mu.Unlock()
		return nil
	}
	fail := func(err error) error {
		db.mu.Lock()
		db.failed = err
		db.mu.Unlock()
		return fmt.Errorf("vtdb: commit failed: %w", err)
	}
	// Pages allocated past the old end of the file and freed again before
	// commit were never written. The file ends at the highest written page;
	// trailing unwritten pages are dropped instead of being counted in npages
	// (which would make the file look truncated at the next open). Unwritten
	// pages below that end are holes that read as zeros; they are free.
	npages := tx.meta.npages
	for ptr := range tx.dirty {
		npages = max(npages, ptr+1)
	}
	reuse := tx.reuse[:0]
	for _, p := range tx.reuse {
		if p < npages {
			reuse = append(reuse, p)
		}
	}
	var snaps []Snapshot
	var pinned map[uint64]bool
	if tx.snapsChanged {
		var err error
		if snaps, err = listSnapshots(tx.tree); err == nil {
			pinned, err = db.pinnedPages(snaps, npages)
		}
		if err != nil {
			tx.done = false
			tx.rollback()
			return err
		}
	}
	ps := int64(db.ps)
	for ptr, page := range tx.dirty {
		if _, err := db.file.WriteAt(page, int64(ptr)*ps); err != nil {
			return fail(err)
		}
	}
	if !db.opts.NoSync {
		if err := db.file.Sync(); err != nil {
			return fail(err)
		}
	}
	if testHookBeforeMeta != nil {
		testHookBeforeMeta(db)
	}
	m := meta{pageSize: db.ps, txid: tx.meta.txid + 1, root: tx.tree.Root, rootHash: tx.tree.RootHash, npages: npages}
	if _, err := db.file.WriteAt(m.encode(db.ps), int64(m.txid%2)*ps); err != nil {
		return fail(err)
	}
	if !db.opts.NoSync {
		if err := db.file.Sync(); err != nil {
			return fail(err)
		}
	}
	for ptr, page := range tx.dirty {
		db.cache.put(ptr, page)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	db.meta = m
	// Pages allocated but freed again before commit were never referenced.
	db.free = append(db.free, reuse...)
	if len(tx.freed) > 0 {
		db.pending = append(db.pending, pendingFree{txid: m.txid, pages: tx.freed})
	}
	if tx.snapsChanged {
		db.setSnapshots(snaps, pinned)
	}
	if db.opts.KeepRecent > 0 {
		db.recent = append(db.recent, Snapshot{Txid: m.txid, RootHash: m.rootHash, Time: time.Now(), root: m.root})
		if n := len(db.recent) - db.opts.KeepRecent; n > 0 {
			db.recent = append(db.recent[:0], db.recent[n:]...)
		}
	}
	db.releasePending()
	return nil
}

// Get returns a copy of the value stored under key.
func (tx *Tx) Get(key []byte) ([]byte, bool, error) {
	if tx.done {
		return nil, false, ErrTxDone
	}
	if reserved(key) {
		return nil, false, ErrReservedKey
	}
	v, ok, err := tx.tree.Get(key)
	return bytes.Clone(v), ok, err
}

// Put stores key -> value.
func (tx *Tx) Put(key, value []byte) error {
	if tx.done {
		return ErrTxDone
	}
	if !tx.writable {
		return ErrReadOnly
	}
	if reserved(key) {
		return ErrReservedKey
	}
	return tx.tree.Put(key, value)
}

// Delete removes key and reports whether it existed.
func (tx *Tx) Delete(key []byte) (bool, error) {
	if tx.done {
		return false, ErrTxDone
	}
	if !tx.writable {
		return false, ErrReadOnly
	}
	if reserved(key) {
		return false, ErrReservedKey
	}
	return tx.tree.Delete(key)
}

// Scan calls fn for each key in [start, end) in order; nil bounds are open.
// The slices passed to fn must not be modified. Return false to stop.
// Reserved keys (0x00...) are never shown.
func (tx *Tx) Scan(start, end []byte, fn func(key, value []byte) bool) error {
	if tx.done {
		return ErrTxDone
	}
	first := []byte{1}
	if bytes.Compare(start, first) < 0 {
		start = first
	}
	if end != nil && bytes.Compare(end, start) <= 0 {
		return nil
	}
	return tx.tree.Scan(start, end, fn)
}

// Prove returns a Merkle proof of what a lookup of key returns in this
// transaction's snapshot (presence with its value, or absence). Verify it
// with btree.VerifyProof against this transaction's RootHash.
func (tx *Tx) Prove(key []byte) (*btree.Proof, error) {
	if tx.done {
		return nil, ErrTxDone
	}
	return tx.tree.Prove(key)
}

// ScanPrefix calls fn for each key that starts with prefix.
func (tx *Tx) ScanPrefix(prefix []byte, fn func(key, value []byte) bool) error {
	return tx.Scan(prefix, btree.PrefixEnd(prefix), fn)
}

// Txid is the commit this transaction started from.
func (tx *Tx) Txid() uint64 { return tx.meta.txid }

// RootHash is the Merkle root of the data this transaction currently sees.
func (tx *Tx) RootHash() btree.Hash { return tx.tree.RootHash }
