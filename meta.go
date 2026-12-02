package vtdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"

	"github.com/Shanks07-404/vtdb/internal/btree"
)

// Meta pages 0 and 1 take turns: commit N writes slot N%2, so the previous
// commit's meta is never overwritten by the commit in progress. At open, the
// valid meta with the highest txid wins.
//
// Layout (little-endian):
//
//	0  magic    [8]byte "VTDB\x00\x01\x00\x00"
//	8  pageSize uint32
//	12 txid     uint64
//	20 root     uint64
//	28 rootHash [32]byte
//	60 npages   uint64   pages in use, including the two meta pages
//	68 crc32c   uint32   over bytes 0..68
const metaSize = 72

var (
	magic       = [8]byte{'V', 'T', 'D', 'B', 0, 1, 0, 0}
	castagnoli  = crc32.MakeTable(crc32.Castagnoli)
	errBadMeta  = errors.New("vtdb: invalid meta page")
	ErrCorrupt  = errors.New("vtdb: database file is corrupt")
	ErrPageSize = errors.New("vtdb: page size mismatch")
)

type meta struct {
	pageSize int
	txid     uint64
	root     uint64
	rootHash btree.Hash
	npages   uint64
}

func (m *meta) encode(pageSize int) []byte {
	b := make([]byte, pageSize)
	copy(b, magic[:])
	binary.LittleEndian.PutUint32(b[8:], uint32(m.pageSize))
	binary.LittleEndian.PutUint64(b[12:], m.txid)
	binary.LittleEndian.PutUint64(b[20:], m.root)
	copy(b[28:60], m.rootHash[:])
	binary.LittleEndian.PutUint64(b[60:], m.npages)
	binary.LittleEndian.PutUint32(b[68:], crc32.Checksum(b[:68], castagnoli))
	return b
}

func decodeMeta(b []byte) (meta, error) {
	var m meta
	if len(b) < metaSize || [8]byte(b[:8]) != magic {
		return m, fmt.Errorf("%w: bad magic", errBadMeta)
	}
	if crc32.Checksum(b[:68], castagnoli) != binary.LittleEndian.Uint32(b[68:]) {
		return m, fmt.Errorf("%w: checksum mismatch", errBadMeta)
	}
	m.pageSize = int(binary.LittleEndian.Uint32(b[8:]))
	m.txid = binary.LittleEndian.Uint64(b[12:])
	m.root = binary.LittleEndian.Uint64(b[20:])
	copy(m.rootHash[:], b[28:60])
	m.npages = binary.LittleEndian.Uint64(b[60:])
	if m.npages < 2 || (m.root != 0 && (m.root < 2 || m.root >= m.npages)) {
		return m, fmt.Errorf("%w: root or page count out of range", errBadMeta)
	}
	return m, nil
}
