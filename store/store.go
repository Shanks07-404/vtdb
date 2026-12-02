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
}

// Store runs commands against a VT-DB database.
type Store struct {
	db   *vtdb.DB
	now  func() time.Time
	logf func(string, ...any)
	lim  Limits
}

// New wraps an open database.
func New(db *vtdb.DB, o *Options) *Store {
	s := &Store{db: db, now: time.Now, logf: func(string, ...any) {}, lim: LimitsFor(db.PageSize())}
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

// Limits returns the size limits in force.
func (s *Store) Limits() Limits { return s.lim }

// Exec runs a pipeline as one transaction on behalf of source. Every value
// it writes is stamped with source and the pipeline's commit time. An error
// means the storage layer failed and nothing was committed; command-level
// errors are reported in the replies.
func (s *Store) Exec(source string, cmds [][]string) ([]Reply, error) {
	if !ValidSource(source) {
		return nil, fmt.Errorf("store: invalid source id %q", source)
	}
	now := s.now().UnixMilli()
	out := make([]Reply, len(cmds))
	err := s.db.Update(func(tx *vtdb.Tx) error {
		o := &op{tx: tx, now: now, stamp: Stamp{Source: source, Time: now}, lim: s.lim}
		for i, c := range cmds {
			r, err := o.exec(c)
			if err != nil {
				return err
			}
			out[i] = r
		}
		return nil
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
		o := &op{tx: tx, now: now, lim: s.lim}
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
			if err := o.purge(d.key, m); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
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
