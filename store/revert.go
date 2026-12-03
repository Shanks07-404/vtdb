package store

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/Shanks07-404/vtdb"
)

// RevertRequest asks to undo everything one source wrote since a commit.
type RevertRequest struct {
	Source string // the source to undo
	Since  uint64 // first commit to consider
	By     string // who asks; the revert commit is logged under this source
	DryRun bool   // compute the plan, change nothing
	// KeepQuarantine leaves the source's pending quarantine entries alone
	// (by default they are discarded with the revert).
	KeepQuarantine bool
}

// RevertChange is one record the revert changes, or decides to leave.
type RevertChange struct {
	Record string `json:"record"` // string | hashField | meta
	Key    string `json:"key"`
	Field  string `json:"field,omitempty"`
	Action string `json:"action"`          // set | delete | create | keep
	Delta  int64  `json:"delta,omitempty"` // counters: how much was removed
	From   string `json:"from,omitempty"`
	To     string `json:"to,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// RevertPlan is what a revert did (or, in a dry run, would do).
type RevertPlan struct {
	Source              string         `json:"source"`
	Since               uint64         `json:"since"`
	By                  string         `json:"by"`
	DryRun              bool           `json:"dryRun"`
	Commits             int            `json:"commits"` // commits by the source since Since
	Changes             []RevertChange `json:"changes"`
	Kept                []RevertChange `json:"kept"` // records left as they are, with why
	DiscardedQuarantine int            `json:"discardedQuarantine"`
	Txid                uint64         `json:"txid,omitempty"` // the revert's commit
}

type recOp struct {
	key   []byte
	value []byte // nil: delete
	delta *int64
	ch    RevertChange
}

// Revert undoes one source's writes since a commit, in one new logged
// commit (unless DryRun). Each record the source changed is replayed from
// the commit log without that source: starting from its value before the
// source's first change, everyone else's changes are applied again in
// order (increments add, sets take their logged value, deletes delete). So
// counters lose exactly the source's increments, honest increments and
// overwrites in between are kept, and plain values the source set or
// deleted come back. A record whose history can't be reconstructed (a
// value too large to keep in the log) is left alone and reported in Kept.
func (s *Store) Revert(req RevertRequest) (*RevertPlan, error) {
	if !ValidSource(req.By) || ReservedSource(req.By) {
		return nil, fmt.Errorf("store: invalid source id %q", req.By)
	}
	if !ValidSource(req.Source) {
		return nil, fmt.Errorf("store: invalid source id %q", req.Source)
	}
	now := s.now().UnixMilli()
	var plan *RevertPlan
	run := func(tx *vtdb.Tx) error {
		p, ops, err := s.planRevert(tx, req, now)
		if err != nil {
			return err
		}
		plan = p
		if req.DryRun {
			return nil
		}
		o := s.newOp(tx, now, req.By)
		for _, op := range ops {
			if err := s.applyOp(o, op); err != nil {
				return err
			}
		}
		if !req.KeepQuarantine {
			if plan.DiscardedQuarantine, err = discardPending(s, o, req.Source, req.Since, req.By); err != nil {
				return err
			}
		}
		if len(o.changes) > 0 {
			plan.Txid = tx.Txid() + 1
		}
		return s.finish(o, req.By)
	}
	var err error
	if req.DryRun {
		err = s.db.View(run)
	} else {
		err = s.db.Update(run)
	}
	if err != nil {
		return nil, err
	}
	return plan, nil
}

type event struct {
	src string
	ch  Change
}

func (s *Store) planRevert(tx *vtdb.Tx, req RevertRequest, now int64) (*RevertPlan, []recOp, error) {
	plan := &RevertPlan{Source: req.Source, Since: req.Since, By: req.By, DryRun: req.DryRun, Changes: []RevertChange{}, Kept: []RevertChange{}}
	commits, err := readCommits(tx, req.Since, "", 0)
	if err != nil {
		return nil, nil, err
	}
	// Every change, per record, from the source's first change of it on.
	hist := map[string][]event{}
	for _, c := range commits {
		if c.Stamp.Source == req.Source {
			plan.Commits++
		}
		for _, ch := range c.Changes {
			k := string(ch.TreeKey)
			if _, started := hist[k]; started || (c.Stamp.Source == req.Source && ch.Cause == CauseWrite) {
				hist[k] = append(hist[k], event{c.Stamp.Source, ch})
			}
		}
	}
	keys := make([]string, 0, len(hist))
	for k := range hist {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var ops []recOp
	for _, k := range keys {
		op, kept, err := s.planRecord(tx, req, []byte(k), hist[k])
		if err != nil {
			return nil, nil, err
		}
		if kept != nil {
			plan.Kept = append(plan.Kept, *kept)
		}
		if op != nil {
			ops = append(ops, *op)
		}
	}
	ops, kept, err := s.fixKeys(tx, req, ops, now)
	if err != nil {
		return nil, nil, err
	}
	plan.Kept = append(plan.Kept, kept...)
	for _, op := range ops {
		plan.Changes = append(plan.Changes, op.ch)
	}
	return plan, ops, nil
}

func describe(k, v []byte) string {
	if v == nil {
		return ""
	}
	if bytes.HasPrefix(k, pfxMeta) {
		m, err := decodeMeta(v)
		if err != nil {
			return "?"
		}
		out := TypeName(m.typ)
		if m.exp != 0 {
			out += ", expires " + time.UnixMilli(m.exp).UTC().Format(time.RFC3339)
		}
		return out + " (by " + m.stamp.Source + ")"
	}
	st, p, err := decodeRecord(v)
	if err != nil {
		return "?"
	}
	return strconv.Quote(string(p)) + " (by " + st.Source + ")"
}

func baseChange(k []byte) RevertChange {
	rec, _ := identity(k)
	c := RevertChange{Key: rec.Key, Field: rec.Field}
	switch rec.Kind {
	case 's':
		c.Record = "string"
	case 'h':
		c.Record = "hashField"
	case 'm':
		c.Record = "meta"
	}
	return c
}

// planRecord replays one record's history without the source.
func (s *Store) planRecord(tx *vtdb.Tx, req RevertRequest, k []byte, evs []event) (*recOp, *RevertChange, error) {
	cur, has, err := tx.Get(k)
	if err != nil {
		return nil, nil, err
	}
	rc := baseChange(k)
	rc.From = describe(k, cur)
	keep := func(why string) (*recOp, *RevertChange, error) {
		rc.Action, rc.Reason = "keep", why
		return nil, &rc, nil
	}
	first := evs[0].ch // the source's first change of this record
	present, val := first.HasPrev, first.Prev
	if present && val == nil {
		return keep("its value before the source's first change was too large to keep in the log")
	}
	computed := false // val was built by arithmetic, not taken from the log
	for i, e := range evs {
		if e.src == req.Source && e.ch.Cause == CauseWrite {
			continue
		}
		switch {
		case e.ch.Kind == ChangeDelete:
			present, val, computed = false, nil, false
		case e.ch.HasDelta:
			var n int64
			if present {
				_, p, err := decodeRecord(val)
				var ok bool
				if err == nil {
					n, ok = parseInt(string(p))
				}
				if !ok {
					return keep("an increment by " + e.src + " lands on a value that isn't a counter without the source's writes")
				}
			}
			present, computed = true, true
			val = encodeRecord(Stamp{Source: req.By, Time: s.now().UnixMilli()}, strconv.AppendInt(nil, n+e.ch.Delta, 10))
		default: // a set by someone else: its value is the next change's previous value, or the current one
			present, computed = true, false
			switch {
			case i+1 < len(evs) && evs[i+1].ch.HasPrev && evs[i+1].ch.Prev != nil:
				val = evs[i+1].ch.Prev
			case i+1 == len(evs) && has:
				val = cur
			default:
				return keep("a value set by " + e.src + " was too large to keep in the log")
			}
		}
	}
	if present == has && (!present || sameValue(val, cur, computed)) {
		return nil, nil, nil // the source's changes are already gone
	}
	if !present {
		rc.Action, rc.Reason = "delete", "absent without "+req.Source+"'s writes"
		return &recOp{key: k, ch: rc}, nil, nil
	}
	rc.Action, rc.To, rc.Reason = "set", describe(k, val), "value without "+req.Source+"'s writes"
	op := &recOp{key: k, value: bytes.Clone(val), ch: rc}
	if computed && has {
		if _, cp, err := decodeRecord(cur); err == nil {
			_, np, _ := decodeRecord(val)
			c, ok1 := parseInt(string(cp))
			n, ok2 := parseInt(string(np))
			if ok1 && ok2 {
				d := n - c
				op.delta, op.ch.Delta = &d, c-n
			}
		}
	}
	if computed && !has {
		_, np, _ := decodeRecord(val)
		if n, ok := parseInt(string(np)); ok {
			op.delta = &n
		}
	}
	return op, nil, nil
}

// sameValue compares stored values; a computed counter equals the current
// one if the numbers match (the stamps differ).
func sameValue(a, b []byte, computed bool) bool {
	if !computed {
		return bytes.Equal(a, b)
	}
	_, pa, e1 := decodeRecord(a)
	_, pb, e2 := decodeRecord(b)
	return e1 == nil && e2 == nil && bytes.Equal(pa, pb)
}

// fixKeys makes every affected Redis key consistent after the record-level
// plan: data needs metadata of the matching type, metadata needs data.
func (s *Store) fixKeys(tx *vtdb.Tx, req RevertRequest, ops []recOp, now int64) ([]recOp, []RevertChange, error) {
	overlay := map[string]*recOp{}
	keysOf := map[string]bool{}
	for i := range ops {
		overlay[string(ops[i].key)] = &ops[i]
		keysOf[ops[i].ch.Key] = true
	}
	final := func(k []byte) ([]byte, bool, error) {
		if op, ok := overlay[string(k)]; ok {
			return op.value, op.value != nil, nil
		}
		return tx.Get(k)
	}
	var kept []RevertChange
	var extra []recOp
	drop := map[string]bool{}
	skipKey := map[string]bool{}
	names := make([]string, 0, len(keysOf))
	for k := range keysOf {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, key := range names {
		_, hasStr, err := final(stringKey(key))
		if err != nil {
			return nil, nil, err
		}
		fields := 0
		seen := map[string]bool{}
		if err := tx.ScanPrefix(hashPrefix(key), func(k, _ []byte) bool {
			seen[string(k)] = true
			if op, ok := overlay[string(k)]; !ok || op.value != nil {
				fields++
			}
			return true
		}); err != nil {
			return nil, nil, err
		}
		for k, op := range overlay {
			if op.ch.Key == key && op.ch.Record == "hashField" && op.value != nil && !seen[k] {
				fields++
			}
		}
		mk := metaKey(key)
		mv, hasMeta, err := final(mk)
		if err != nil {
			return nil, nil, err
		}
		curMeta, curHas, err := tx.Get(mk)
		if err != nil {
			return nil, nil, err
		}
		inconsistent := ""
		switch {
		case hasStr && fields > 0:
			inconsistent = "it would hold both a string and hash fields"
		case (hasStr || fields > 0) && !hasMeta:
			if curHas { // keep the metadata others still need
				drop[string(mk)] = true
				rc := baseChange(mk)
				rc.Action, rc.From, rc.Reason = "keep", describe(mk, curMeta), "the key still holds data from other sources"
				kept = append(kept, rc)
				mv, hasMeta = curMeta, true
			} else {
				typ := typeHash
				if hasStr {
					typ = typeString
				}
				v := encodeMeta(Stamp{Source: req.By, Time: now}, typ, 0)
				rc := baseChange(mk)
				rc.Action, rc.To, rc.Reason = "create", describe(mk, v), "restored data needs metadata"
				extra = append(extra, recOp{key: mk, value: v, ch: rc})
				mv, hasMeta = v, true
			}
		case !hasStr && fields == 0 && hasMeta:
			if op, ok := overlay[string(mk)]; ok {
				op.value = nil
				op.ch.Action, op.ch.To, op.ch.Reason = "delete", "", "no data left under the key"
			} else {
				rc := baseChange(mk)
				rc.Action, rc.From, rc.Reason = "delete", describe(mk, curMeta), "no data left under the key"
				extra = append(extra, recOp{key: mk, ch: rc})
			}
			hasMeta = false
		}
		if hasMeta && inconsistent == "" {
			m, err := decodeMeta(mv)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: %q: %v", ErrLayout, key, err)
			}
			if (m.typ == typeString && fields > 0) || (m.typ == typeHash && hasStr) {
				inconsistent = "its metadata would say " + TypeName(m.typ) + " but the data would disagree"
			}
		}
		if inconsistent != "" {
			// Honest commands behaved differently because of the source's
			// writes (e.g. one made the key a string): leave the whole key
			// alone and report it.
			skipKey[key] = true
			kept = append(kept, RevertChange{Key: key, Action: "keep", Reason: inconsistent + " after the replay; left as it is, resolve by hand"})
		}
	}
	out := ops[:0]
	for _, op := range append(ops, extra...) {
		if !drop[string(op.key)] && !skipKey[op.ch.Key] {
			out = append(out, op)
		}
	}
	return out, kept, nil
}

// applyOp writes one planned record through the log, keeping the expiry
// index in step with metadata changes.
func (s *Store) applyOp(o *op, op recOp) error {
	if bytes.HasPrefix(op.key, pfxMeta) {
		key := string(op.key[len(pfxMeta):])
		var oldExp, newExp int64
		if cur, ok, err := o.tx.Get(op.key); err != nil {
			return err
		} else if ok {
			m, err := decodeMeta(cur)
			if err != nil {
				return err
			}
			oldExp = m.exp
		}
		if op.value != nil {
			m, err := decodeMeta(op.value)
			if err != nil {
				return err
			}
			newExp = m.exp
		}
		if oldExp != newExp {
			if oldExp != 0 {
				if _, err := o.tx.Delete(expiryKey(oldExp, key)); err != nil {
					return err
				}
			}
			if newExp != 0 {
				if err := o.tx.Put(expiryKey(newExp, key), nil); err != nil {
					return err
				}
			}
		}
	}
	if op.value == nil {
		return o.del(op.key, CauseWrite)
	}
	return o.put(op.key, op.value, CauseWrite, op.delta)
}

// TxidAt returns the first logged commit at or after t (or the next txid
// if there is none), for "revert since <time>".
func (s *Store) TxidAt(t time.Time) (uint64, error) {
	var out uint64
	err := s.db.View(func(tx *vtdb.Tx) error {
		out = tx.Txid() + 1
		cs, err := readCommits(tx, 0, "", 0)
		if err != nil {
			return err
		}
		for _, c := range cs {
			if c.Stamp.Time >= t.UnixMilli() {
				out = c.Txid
				return nil
			}
		}
		return nil
	})
	return out, err
}
