// Package store is VT-DB's type layer: Redis-style strings, counters and
// hashes with expiry, encoded onto the ordered keys of the Merkle B+tree.
//
// A pipeline of commands runs as one write transaction: all of its changes
// commit together (one fsync-ordered commit) or not at all, and no other
// pipeline sees a partial result. As in Redis MULTI/EXEC and the Upstash
// REST API, a command that fails returns an error reply and changes nothing,
// and the other commands in the pipeline still run.
package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/btree"
)

// Reply is the result of one command: Err is set if the command failed,
// otherwise Val is nil, an int64, a string or a []string.
type Reply struct {
	Val any
	Err string
}

// Limits are VT-DB's size limits, derived from the page size so that every
// tree key and value fits in one node.
type Limits struct {
	MaxKey      int // bytes in a Redis key
	MaxKeyField int // bytes in a hash key plus field name
	MaxValue    int // bytes in a string value
}

// LimitsFor returns the limits for a database with the given page size.
func LimitsFor(pageSize int) Limits {
	tk := btree.MaxKey(pageSize)
	return Limits{
		MaxKey:      tk - len(pfxExpiry) - 8, // x|<8-byte time>K is the longest tree key for a key alone
		MaxKeyField: tk - len(pfxHash) - 2,
		MaxValue:    btree.MaxValue(pageSize) - maxHeader,
	}
}

// Options configure a Store.
type Options struct {
	// Now is the clock (default time.Now). Tests replace it.
	Now func() time.Time
	// Logf receives sweeper errors (default: discarded).
	Logf func(format string, args ...any)
	// KeepDays is how long daily snapshots are retained (default 400;
	// negative disables daily snapshots).
	KeepDays int
}

// Store runs commands against a VT-DB database.
type Store struct {
	db       *vtdb.DB
	now      func() time.Time
	logf     func(string, ...any)
	lim      Limits
	keepDays int
}

// New wraps an open database.
func New(db *vtdb.DB, o *Options) *Store {
	s := &Store{db: db, now: time.Now, logf: func(string, ...any) {}, lim: LimitsFor(db.PageSize()), keepDays: 400}
	if o != nil && o.KeepDays != 0 {
		s.keepDays = o.KeepDays
	}
	if o != nil && o.Now != nil {
		s.now = o.Now
	}
	if o != nil && o.Logf != nil {
		s.logf = o.Logf
	}
	return s
}

// DB returns the underlying database.
func (s *Store) DB() *vtdb.DB { return s.db }

// Now reads the store's clock.
func (s *Store) Now() time.Time { return s.now() }

// Limits returns the size limits in force.
func (s *Store) Limits() Limits { return s.lim }

// Exec runs a pipeline as one transaction on behalf of source. Every value
// it writes is stamped with source and the pipeline's commit time. An error
// means the storage layer failed and nothing was committed; command-level
// errors are reported in the replies.
func (s *Store) Exec(source string, cmds [][]string) ([]Reply, error) {
	if !ValidSource(source) || ReservedSource(source) {
		return nil, fmt.Errorf("store: invalid source id %q", source)
	}
	now := s.now().UnixMilli()
	out := make([]Reply, len(cmds))
	err := s.db.Update(func(tx *vtdb.Tx) error {
		o := s.newOp(tx, now, source)
		for i, c := range cmds {
			r, err := o.exec(c)
			if err != nil {
				return err
			}
			out[i] = r
		}
		return s.finish(o, source)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Sweep deletes up to max keys whose expiry has passed, in one transaction,
// walking the expiry index in time order. It returns how many it deleted.
func (s *Store) Sweep(max int) (int, error) {
	now := s.now().UnixMilli()
	n := 0
	err := s.db.Update(func(tx *vtdb.Tx) error {
		n = 0
		type due struct {
			at  int64
			key string
		}
		var list []due
		end := expiryKey(now+1, "")
		err := tx.Scan(pfxExpiry, end, func(k, _ []byte) bool {
			at, key, ok := splitExpiryKey(k)
			if !ok {
				return false
			}
			list = append(list, due{at, key})
			return len(list) < max
		})
		if err != nil {
			return err
		}
		o := s.newOp(tx, now, SourceExpiry)
		for _, d := range list {
			v, ok, err := tx.Get(metaKey(d.key))
			if err != nil {
				return err
			}
			if !ok {
				return fmt.Errorf("%w: expiry index entry for %q has no metadata", ErrLayout, d.key)
			}
			m, err := decodeMeta(v)
			if err != nil {
				return err
			}
			if m.exp != d.at {
				return fmt.Errorf("%w: expiry index for %q says %d, metadata says %d", ErrLayout, d.key, d.at, m.exp)
			}
			if err := o.purge(d.key, m, CauseExpiry); err != nil {
				return err
			}
			n++
		}
		return s.finish(o, SourceExpiry)
	})
	return n, err
}

func (s *Store) newOp(tx *vtdb.Tx, now int64, source string) *op {
	return &op{tx: tx, now: now, stamp: Stamp{Source: source, Time: now}, lim: s.lim,
		base: tx.RootHash(), maxValue: btree.MaxValue(s.db.PageSize())}
}

// finish ends a commit that changed something: it takes the daily snapshot
// if one is due and writes the commit log. A commit that changed nothing
// writes nothing (and so doesn't commit at all).
func (s *Store) finish(o *op, source string) error {
	if len(o.changes) == 0 {
		return nil
	}
	if err := s.daily(o); err != nil {
		return err
	}
	return o.flushLog(source)
}

// daily retains the state before the first changing commit of each UTC
// day (the state at the end of the previous one), and releases daily
// snapshots older than KeepDays.
func (s *Store) daily(o *op) error {
	if s.keepDays < 0 || o.tx.Txid() == 0 {
		return nil
	}
	snaps, err := o.tx.Snapshots()
	if err != nil {
		return err
	}
	now := time.UnixMilli(o.now).UTC()
	today := now.Truncate(24 * time.Hour)
	// The base commit's own time comes from its log header; a base that was
	// committed before today is the state at the end of an earlier day.
	base := o.tx.Txid()
	baseTime := time.Time{}
	if v, ok, err := o.tx.Get(commitKey(base, 0)); err != nil {
		return err
	} else if ok {
		if st, _, err := decodeRecord(v); err == nil {
			baseTime = time.UnixMilli(st.Time)
		}
	}
	if baseTime.Before(today) && (len(snaps) == 0 || snaps[len(snaps)-1].Txid < base) {
		if err := o.tx.RetainBase(now); err != nil {
			return err
		}
	}
	cutoff := now.Add(-time.Duration(s.keepDays) * 24 * time.Hour)
	for _, sn := range snaps {
		if sn.Time.Before(cutoff) {
			if _, err := o.tx.Release(sn.Txid); err != nil {
				return err
			}
		}
	}
	return nil
}

// RunSweeper calls Sweep every interval until ctx is cancelled, draining all
// expired keys in batches of 1,000 each time.
func (s *Store) RunSweeper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for ctx.Err() == nil {
			n, err := s.Sweep(1000)
			if err != nil {
				s.logf("vtdb: sweeper: %v", err)
				break
			}
			if n < 1000 {
				break
			}
		}
	}
}

// ErrLayout reports that the type layer's records are inconsistent.
var ErrLayout = errors.New("store: inconsistent layout")

func splitExpiryKey(k []byte) (int64, string, bool) {
	if len(k) < len(pfxExpiry)+8 {
		return 0, "", false
	}
	b := k[len(pfxExpiry):]
	return int64(binary.BigEndian.Uint64(b)), string(b[8:]), true
}
