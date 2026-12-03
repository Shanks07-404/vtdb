package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Shanks07-404/vtdb"
	"github.com/Shanks07-404/vtdb/internal/btree"
	"github.com/Shanks07-404/vtdb/verify"
)

// Quarantine records: a pipeline a verifier didn't trust, kept aside where
// reads can't see it, until an admin approves (it is then applied as a
// normal, logged commit by its original source) or discards it.
//
//	q|<id u64 BE><part u16 BE = 0>   header: [record header][JSON QItem without commands]
//	q|<id u64 BE><part u16 BE = i>   the commands, as JSON, in chunks
//
// The id is the txid of the commit that stored it.

var pfxQuarantine = []byte("q|")

// Quarantine statuses.
const (
	QPending   = "pending"
	QApproved  = "approved"
	QDiscarded = "discarded"
	QRejected  = "rejected" // refused outright; kept for the record
)

// QItem is one quarantined (or recorded rejected) pipeline.
type QItem struct {
	ID          uint64     `json:"id"`
	Status      string     `json:"status"`
	Source      string     `json:"source"`
	TimeMs      int64      `json:"timeMs"`
	Action      string     `json:"action"` // quarantine | reject
	Score       float64    `json:"score"`
	Reasons     []string   `json:"reasons"`
	Cmds        [][]string `json:"cmds,omitempty"`
	DecidedBy   string     `json:"decidedBy,omitempty"`
	DecidedMs   int64      `json:"decidedMs,omitempty"`
	AppliedTxid uint64     `json:"appliedTxid,omitempty"`
}

// ErrNoQuarantine is returned for an unknown id or one already decided.
var ErrNoQuarantine = errors.New("store: no such pending quarantine entry")

func qKey(id uint64, part uint16) []byte {
	k := binary.BigEndian.AppendUint64(bytes.Clone(pfxQuarantine), id)
	return binary.BigEndian.AppendUint16(k, part)
}

// HashGetAll implements verify.View without side effects: an expired key
// reads as missing (it is not purged here).
func (o *op) HashGetAll(key string) (map[string]string, error) {
	out := map[string]string{}
	if len(key) > o.lim.MaxKey {
		return out, nil
	}
	v, ok, err := o.tx.Get(metaKey(key))
	if err != nil || !ok {
		return out, err
	}
	m, err := decodeMeta(v)
	if err != nil {
		return nil, err
	}
	if m.typ != typeHash || (m.exp != 0 && m.exp <= o.now) {
		return out, nil
	}
	pfx := hashPrefix(key)
	var bad error
	err = o.tx.ScanPrefix(pfx, func(k, v []byte) bool {
		_, p, err := decodeRecord(v)
		if err != nil {
			bad = err
			return false
		}
		out[string(k[len(pfx):])] = string(p)
		return true
	})
	if err == nil {
		err = bad
	}
	return out, err
}

// hold stores a pipeline the policy didn't accept and builds the replies.
func (s *Store) hold(o *op, w *verify.Write, d verify.Decision) ([]Reply, error) {
	reasons := d.Reasons()
	first := ""
	if len(reasons) > 0 {
		first = reasons[0]
	}
	action := d.Action
	n, err := s.quarantineCount(o.tx)
	if err != nil {
		return nil, err
	}
	full := n >= s.maxQuarantine
	if full && action == verify.Quarantine {
		action = verify.Reject
		reasons = append(reasons, "quarantine is full")
	}
	id := o.tx.Txid() + 1
	if !full {
		item := QItem{ID: id, Status: QPending, Source: w.Source, TimeMs: o.now, Action: action.String(),
			Reasons: reasons, Cmds: w.Cmds}
		for _, f := range d.Findings {
			item.Score = max(item.Score, f.Verdict.Score)
		}
		if action == verify.Reject {
			item.Status = QRejected
		}
		if err := s.putQItem(o, item); err != nil {
			return nil, err
		}
		if err := o.markTime(); err != nil {
			return nil, err
		}
		s.qCount++
	}
	msg := "VTDB REJECTED: " + first
	if action == verify.Quarantine {
		msg = fmt.Sprintf("VTDB QUARANTINED q%d: %s", id, first)
	}
	out := make([]Reply, len(w.Cmds))
	for i := range out {
		out[i] = Reply{Err: sanitize(msg)}
	}
	return out, nil
}

func (s *Store) quarantineCount(tx *vtdb.Tx) (int, error) {
	if s.qCount >= 0 {
		return s.qCount, nil
	}
	n := 0
	err := tx.ScanPrefix(pfxQuarantine, func(k, _ []byte) bool {
		if binary.BigEndian.Uint16(k[len(k)-2:]) == 0 {
			n++
		}
		return true
	})
	if err == nil {
		s.qCount = n
	}
	return n, err
}

func (s *Store) putQItem(o *op, item QItem) error {
	cmds, err := json.Marshal(item.Cmds)
	if err != nil {
		return err
	}
	head := item
	head.Cmds = nil
	hj, err := json.Marshal(head)
	if err != nil {
		return err
	}
	chunk := btree.MaxValue(s.db.PageSize()) - 16
	parts := 0
	for off := 0; off < len(cmds); off += chunk {
		parts++
		if err := o.tx.Put(qKey(item.ID, uint16(parts)), cmds[off:min(off+chunk, len(cmds))]); err != nil {
			return err
		}
	}
	hv := encodeRecord(Stamp{Source: item.Source, Time: item.TimeMs}, hj)
	if len(hv) > btree.MaxValue(s.db.PageSize()) {
		return fmt.Errorf("store: quarantine header too large (%d reasons)", len(item.Reasons))
	}
	return o.tx.Put(qKey(item.ID, 0), hv)
}

func getQItem(tx *vtdb.Tx, id uint64, withCmds bool) (QItem, bool, error) {
	var item QItem
	v, ok, err := tx.Get(qKey(id, 0))
	if err != nil || !ok {
		return item, false, err
	}
	_, p, err := decodeRecord(v)
	if err == nil {
		err = json.Unmarshal(p, &item)
	}
	if err != nil {
		return item, false, fmt.Errorf("%w: quarantine %d: %v", ErrLayout, id, err)
	}
	if withCmds {
		var buf []byte
		for part := uint16(1); ; part++ {
			c, ok, err := tx.Get(qKey(id, part))
			if err != nil {
				return item, false, err
			}
			if !ok {
				break
			}
			buf = append(buf, c...)
		}
		if err := json.Unmarshal(buf, &item.Cmds); err != nil {
			return item, false, fmt.Errorf("%w: quarantine %d commands: %v", ErrLayout, id, err)
		}
	}
	return item, true, nil
}

// Quarantined lists entries, newest first, optionally only one status,
// at most limit (0 = all), with their commands.
func (s *Store) Quarantined(status string, limit int) ([]QItem, error) {
	var out []QItem
	err := s.db.View(func(tx *vtdb.Tx) error {
		var ids []uint64
		if err := tx.ScanPrefix(pfxQuarantine, func(k, _ []byte) bool {
			if binary.BigEndian.Uint16(k[len(k)-2:]) == 0 {
				ids = append(ids, binary.BigEndian.Uint64(k[2:]))
			}
			return true
		}); err != nil {
			return err
		}
		for i := len(ids) - 1; i >= 0; i-- {
			item, _, err := getQItem(tx, ids[i], true)
			if err != nil {
				return err
			}
			if status != "" && item.Status != status {
				continue
			}
			out = append(out, item)
			if limit > 0 && len(out) == limit {
				break
			}
		}
		return nil
	})
	return out, err
}

// Approve applies a pending entry as a normal commit by its original source
// (verifiers are not run again), records who approved it, and returns the
// replies its commands got.
func (s *Store) Approve(id uint64, by string) ([]Reply, error) {
	var out []Reply
	now := s.now().UnixMilli()
	err := s.db.Update(func(tx *vtdb.Tx) error {
		item, ok, err := getQItem(tx, id, true)
		if err != nil {
			return err
		}
		if !ok || item.Status != QPending {
			return ErrNoQuarantine
		}
		o := s.newOp(tx, now, item.Source)
		for _, c := range item.Cmds {
			r, err := o.exec(c)
			if err != nil {
				return err
			}
			out = append(out, r)
		}
		item.Status, item.DecidedBy, item.DecidedMs = QApproved, by, now
		if len(o.changes) > 0 {
			item.AppliedTxid = tx.Txid() + 1
		}
		if err := s.putQItem(o, item); err != nil {
			return err
		}
		return s.finish(o, item.Source)
	})
	return out, err
}

// Discard marks a pending entry discarded: it is never applied.
func (s *Store) Discard(id uint64, by string) error {
	now := s.now().UnixMilli()
	return s.db.Update(func(tx *vtdb.Tx) error {
		item, ok, err := getQItem(tx, id, true)
		if err != nil {
			return err
		}
		if !ok || item.Status != QPending {
			return ErrNoQuarantine
		}
		item.Status, item.DecidedBy, item.DecidedMs = QDiscarded, by, now
		o := s.newOp(tx, now, by)
		if err := s.putQItem(o, item); err != nil {
			return err
		}
		return o.markTime()
	})
}

// discardPending discards a source's pending entries with id >= since,
// inside a revert. It returns how many.
func discardPending(s *Store, o *op, source string, since uint64, by string) (int, error) {
	var ids []uint64
	if err := o.tx.Scan(qKey(since, 0), btree.PrefixEnd(pfxQuarantine), func(k, _ []byte) bool {
		if binary.BigEndian.Uint16(k[len(k)-2:]) == 0 {
			ids = append(ids, binary.BigEndian.Uint64(k[2:]))
		}
		return true
	}); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		item, _, err := getQItem(o.tx, id, true)
		if err != nil {
			return 0, err
		}
		if item.Source != source || item.Status != QPending {
			continue
		}
		item.Status, item.DecidedBy, item.DecidedMs = QDiscarded, by, o.now
		item.Reasons = append(item.Reasons, "discarded by revert of "+source)
		if err := s.putQItem(o, item); err != nil {
			return 0, err
		}
		n++
	}
	return n, nil
}
