package attest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Shanks07-404/vtdb/internal/btree"
	"github.com/Shanks07-404/vtdb/store"
)

// RootJSON is the wire form of a signed root.
type RootJSON struct {
	Txid      uint64 `json:"txid"`
	RootHash  string `json:"rootHash"`
	Time      string `json:"time"` // RFC 3339, UTC, milliseconds
	TimeMs    int64  `json:"timeMs"`
	PublicKey string `json:"publicKey"`
	KeyID     string `json:"keyId"`
	Signature string `json:"signature"`
}

// ToJSON converts a signed root to its wire form.
func (s Signed) ToJSON() RootJSON {
	return RootJSON{
		Txid: s.Txid, RootHash: hex.EncodeToString(s.RootHash[:]),
		Time: s.Time.UTC().Format("2006-01-02T15:04:05.000Z07:00"), TimeMs: s.Time.UnixMilli(),
		PublicKey: hex.EncodeToString(s.PublicKey), KeyID: KeyID(s.PublicKey), Signature: hex.EncodeToString(s.Signature),
	}
}

// FromJSON parses the wire form (it does not verify the signature).
func (j RootJSON) FromJSON() (Signed, error) {
	var s Signed
	h, err := hex.DecodeString(j.RootHash)
	if err != nil || len(h) != btree.HashSize {
		return s, errors.New("attest: rootHash must be 32 bytes in hex")
	}
	copy(s.RootHash[:], h)
	if s.PublicKey, err = hex.DecodeString(j.PublicKey); err != nil || len(s.PublicKey) != ed25519.PublicKeySize {
		return s, errors.New("attest: publicKey must be 32 bytes in hex")
	}
	if s.Signature, err = hex.DecodeString(j.Signature); err != nil || len(s.Signature) != ed25519.SignatureSize {
		return s, errors.New("attest: signature must be 64 bytes in hex")
	}
	s.Txid, s.Time = j.Txid, time.UnixMilli(j.TimeMs)
	if j.Time != s.ToJSON().Time {
		return s, errors.New("attest: time and timeMs disagree")
	}
	return s, nil
}

// NodeJSON is one node of a Merkle proof path.
type NodeJSON struct {
	Leaf   bool     `json:"leaf"`
	Keys   []string `json:"keys"`             // base64
	Values []string `json:"values,omitempty"` // base64, leaves
	Hashes []string `json:"hashes,omitempty"` // hex, internal nodes
}

// ProofJSON is the wire form of a Merkle proof.
type ProofJSON struct {
	Nodes []NodeJSON `json:"nodes"`
}

// EncodeProof converts a Merkle proof to its wire form.
func EncodeProof(p *btree.Proof) ProofJSON {
	out := ProofJSON{Nodes: []NodeJSON{}}
	for _, n := range p.Nodes {
		nj := NodeJSON{Leaf: n.Leaf, Keys: []string{}}
		for _, e := range n.Entries {
			nj.Keys = append(nj.Keys, base64.StdEncoding.EncodeToString(e.Key))
			if n.Leaf {
				nj.Values = append(nj.Values, base64.StdEncoding.EncodeToString(e.Val))
			} else {
				nj.Hashes = append(nj.Hashes, hex.EncodeToString(e.Hash[:]))
			}
		}
		out.Nodes = append(out.Nodes, nj)
	}
	return out
}

// DecodeProof parses the wire form. It checks shape only; VerifyProof does
// the rest.
func DecodeProof(pj ProofJSON) (*btree.Proof, error) {
	if len(pj.Nodes) > btree.MaxProofDepth {
		return nil, fmt.Errorf("attest: proof path of %d nodes", len(pj.Nodes))
	}
	p := &btree.Proof{}
	for d, nj := range pj.Nodes {
		if len(nj.Keys) > 0xffff || (nj.Leaf && (len(nj.Values) != len(nj.Keys) || nj.Hashes != nil)) || (!nj.Leaf && (len(nj.Hashes) != len(nj.Keys) || nj.Values != nil)) {
			return nil, fmt.Errorf("attest: proof node %d has the wrong shape", d)
		}
		n := &btree.Node{Leaf: nj.Leaf, Entries: make([]btree.Entry, len(nj.Keys))}
		for i, k := range nj.Keys {
			var err error
			if n.Entries[i].Key, err = base64.StdEncoding.DecodeString(k); err != nil {
				return nil, fmt.Errorf("attest: proof node %d key %d: %v", d, i, err)
			}
			if nj.Leaf {
				if n.Entries[i].Val, err = base64.StdEncoding.DecodeString(nj.Values[i]); err != nil {
					return nil, fmt.Errorf("attest: proof node %d value %d: %v", d, i, err)
				}
				continue
			}
			h, err := hex.DecodeString(nj.Hashes[i])
			if err != nil || len(h) != btree.HashSize {
				return nil, fmt.Errorf("attest: proof node %d hash %d is malformed", d, i)
			}
			copy(n.Entries[i].Hash[:], h)
		}
		p.Nodes = append(p.Nodes, n)
	}
	return p, nil
}

// Bundle is everything needed to check a key offline: the signed root and
// the key proof against it. It is what GET /proof returns and what
// `vtdb verify` reads.
type Bundle struct {
	Root  RootJSON  `json:"root"`
	Key   string    `json:"key"`
	Field *string   `json:"field,omitempty"`
	Meta  ProofJSON `json:"metaProof"`
	Value ProofJSON `json:"valueProof"`
}

// NewBundle signs the proof's root and packages it.
func NewBundle(key ed25519.PrivateKey, kp *store.KeyProof) Bundle {
	s := Sign(key, Root{Txid: kp.Txid, RootHash: kp.RootHash, Time: kp.Time})
	return Bundle{Root: s.ToJSON(), Key: kp.Key, Field: kp.Field, Meta: EncodeProof(kp.Meta), Value: EncodeProof(kp.Value)}
}

// Verify checks the signature (against trusted if given), both Merkle
// proofs against the signed root, and their consistency, and returns what
// they establish.
func (b Bundle) Verify(trusted ed25519.PublicKey) (Signed, store.KeyFacts, error) {
	s, err := b.Root.FromJSON()
	if err != nil {
		return s, store.KeyFacts{}, err
	}
	if err := s.Verify(trusted); err != nil {
		return s, store.KeyFacts{}, err
	}
	meta, err := DecodeProof(b.Meta)
	if err != nil {
		return s, store.KeyFacts{}, err
	}
	val, err := DecodeProof(b.Value)
	if err != nil {
		return s, store.KeyFacts{}, err
	}
	facts, err := store.VerifyKeyProof(&store.KeyProof{Txid: s.Txid, RootHash: s.RootHash, Time: s.Time, Key: b.Key, Field: b.Field, Meta: meta, Value: val})
	return s, facts, err
}

// DecodeBundle parses a bundle from JSON, refusing unknown fields.
func DecodeBundle(data []byte) (Bundle, error) {
	var b Bundle
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return b, fmt.Errorf("attest: bundle: %w", err)
	}
	if dec.More() {
		return b, errors.New("attest: bundle: trailing data")
	}
	return b, nil
}
