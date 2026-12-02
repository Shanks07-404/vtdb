// Package attest signs VT-DB roots and verifies proofs offline.
//
// A signed root says: "at Time, commit Txid with Merkle root RootHash was
// the current state of this database." It is an Ed25519 signature over
//
//	"vtdb-root-v1\n" || txid (u64 BE) || root hash (32 bytes) || time (Unix ms, i64 BE)
//
// Publishing signed roots somewhere the database owner can't rewrite (the
// public roots log) pins history: any later proof against a published root
// either verifies or exposes an edit.
package attest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

// Root is one attested commit.
type Root struct {
	Txid     uint64
	RootHash btree.Hash
	Time     time.Time
}

const domain = "vtdb-root-v1\n"

// Message is the exact byte string that gets signed.
func (r Root) Message() []byte {
	b := []byte(domain)
	b = binary.BigEndian.AppendUint64(b, r.Txid)
	b = append(b, r.RootHash[:]...)
	return binary.BigEndian.AppendUint64(b, uint64(r.Time.UnixMilli()))
}

// Signed is a root with its signature and the key that made it.
type Signed struct {
	Root
	PublicKey ed25519.PublicKey
	Signature []byte
}

// ErrBadSignature is returned when a signed root doesn't verify.
var ErrBadSignature = errors.New("attest: signature does not verify")

// Sign signs r. Ed25519 is deterministic: the same root always gets the
// same signature.
func Sign(key ed25519.PrivateKey, r Root) Signed {
	r.Time = time.UnixMilli(r.Time.UnixMilli()) // the message has millisecond precision
	return Signed{Root: r, PublicKey: key.Public().(ed25519.PublicKey), Signature: ed25519.Sign(key, r.Message())}
}

// Verify checks the signature. If trusted is non-nil the signing key must be
// that key; without it the signature only shows the root is self-consistent.
func (s Signed) Verify(trusted ed25519.PublicKey) error {
	if len(s.PublicKey) != ed25519.PublicKeySize || len(s.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed key or signature", ErrBadSignature)
	}
	if trusted != nil && !bytes.Equal(trusted, s.PublicKey) {
		return fmt.Errorf("%w: signed by %s, expected %s", ErrBadSignature, KeyID(s.PublicKey), KeyID(trusted))
	}
	if !ed25519.Verify(s.PublicKey, s.Message(), s.Signature) {
		return ErrBadSignature
	}
	return nil
}

// KeyID is a short, stable name for a public key: hex of the first 8 bytes
// of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:8])
}

// GenerateKey returns a new private key and its 32-byte seed in hex, the
// form VTDB_SIGNING_KEY / the key file hold.
func GenerateKey() (ed25519.PrivateKey, string, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, "", err
	}
	return ed25519.NewKeyFromSeed(seed), hex.EncodeToString(seed), nil
}

// ParseKey reads a private key from its hex seed.
func ParseKey(seedHex string) (ed25519.PrivateKey, error) {
	seed, err := hex.DecodeString(strings.TrimSpace(seedHex))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("attest: signing key must be a 32-byte seed in hex (64 characters)")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// LoadKey reads the signing key from a file holding the hex seed. The file
// must not be readable by group or others.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("attest: %s is readable by others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseKey(string(b))
}

// ParsePublicKey reads a public key in hex.
func ParsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("attest: public key must be 32 bytes in hex (64 characters)")
	}
	return ed25519.PublicKey(b), nil
}

// CheckHistory compares the database's current signed root and the roots it
// still retains with roots published earlier (e.g. the public roots log),
// and reports anything that means history was changed:
//   - the current commit is older than a published one (rolled back);
//   - a retained commit has a different root than was published (edited);
//   - the current commit has a published txid but a different root.
//
// Published commits the database no longer retains are listed in missing;
// they can't be checked, but aren't by themselves evidence of tampering.
func CheckHistory(published []Signed, current Signed, retained []Signed) (missing []uint64, err error) {
	have := map[uint64]btree.Hash{current.Txid: current.RootHash}
	for _, r := range retained {
		have[r.Txid] = r.RootHash
	}
	for _, p := range published {
		if p.Txid > current.Txid {
			return nil, fmt.Errorf("attest: rolled back: commit %d was published, the database is at %d", p.Txid, current.Txid)
		}
		h, ok := have[p.Txid]
		switch {
		case !ok:
			missing = append(missing, p.Txid)
		case h != p.RootHash:
			return nil, fmt.Errorf("attest: commit %d was published with root %x, the database now has %x", p.Txid, p.RootHash[:8], h[:8])
		}
	}
	return missing, nil
}
