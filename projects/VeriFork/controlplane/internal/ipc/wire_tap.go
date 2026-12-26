package ipc

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

// TapEntry captures an exact binary IPC frame crossing the Go <-> C++20 boundary.
type TapEntry struct {
	Seq         uint64 `json:"seq"`
	TimestampNs int64  `json:"timestamp_ns"`
	Direction   string `json:"direction"`
	Opcode      uint16 `json:"opcode"`
	OpcodeName  string `json:"opcode_name"`
	Flags       uint16 `json:"flags"`
	RequestID   uint64 `json:"request_id"`
	PayloadLen  uint32 `json:"payload_len"`
	CRC32C      uint32 `json:"crc32c"`
	CRCValid    bool   `json:"crc_valid"`
	RawHex      string `json:"raw_hex"`
	RawBase64   string `json:"raw_base64"`
}

// WireTap is a bounded thread-safe ring buffer recording raw IPC frames for the Observatory.
type WireTap struct {
	mu       sync.Mutex
	capacity int
	entries  []TapEntry
	head     int
	size     int
	seq      uint64
}

func NewWireTap(capacity int) *WireTap {
	if capacity <= 0 {
		capacity = 4096
	}
	return &WireTap{
		capacity: capacity,
		entries:  make([]TapEntry, capacity),
	}
}

func (wt *WireTap) Record(dir string, raw []byte) {
	if wt == nil || len(raw) == 0 {
		return
	}
	var op, flags uint16
	var reqID uint64
	var plen, gotCRC uint32
	var crcOK bool

	if len(raw) >= wire.FrameHeaderSize+wire.FrameTrailerSize {
		flags = binary.LittleEndian.Uint16(raw[6:8])
		op = binary.LittleEndian.Uint16(raw[8:10])
		plen = binary.LittleEndian.Uint32(raw[12:16])
		reqID = binary.LittleEndian.Uint64(raw[16:24])
		if len(raw) == wire.FrameHeaderSize+int(plen)+wire.FrameTrailerSize {
			gotCRC = binary.LittleEndian.Uint32(raw[len(raw)-4:])
			wantCRC := wire.ComputeCRC32C(raw[:len(raw)-4])
			crcOK = (gotCRC == wantCRC)
		}
	}

	preview := raw
	if len(preview) > 256 {
		preview = raw[:256]
	}

	wt.mu.Lock()
	wt.seq++
	entry := TapEntry{
		Seq:         wt.seq,
		TimestampNs: time.Now().UnixNano(),
		Direction:   dir,
		Opcode:      op,
		OpcodeName:  wire.OpcodeName(op),
		Flags:       flags,
		RequestID:   reqID,
		PayloadLen:  plen,
		CRC32C:      gotCRC,
		CRCValid:    crcOK,
		RawHex:      hex.EncodeToString(preview),
		RawBase64:   base64.StdEncoding.EncodeToString(preview),
	}
	idx := (wt.head + wt.size) % wt.capacity
	if wt.size == wt.capacity {
		wt.entries[wt.head] = entry
		wt.head = (wt.head + 1) % wt.capacity
	} else {
		wt.entries[idx] = entry
		wt.size++
	}
	wt.mu.Unlock()
}

func (wt *WireTap) Snapshot(limit int) []TapEntry {
	if wt == nil {
		return nil
	}
	wt.mu.Lock()
	defer wt.mu.Unlock()
	if wt.size == 0 {
		return []TapEntry{}
	}
	n := wt.size
	if limit > 0 && limit < n {
		n = limit
	}
	startOffset := wt.size - n
	out := make([]TapEntry, n)
	for i := 0; i < n; i++ {
		out[i] = wt.entries[(wt.head+startOffset+i)%wt.capacity]
	}
	return out
}

func (wt *WireTap) Count() uint64 {
	if wt == nil {
		return 0
	}
	wt.mu.Lock()
	defer wt.mu.Unlock()
	return wt.seq
}

func (wt *WireTap) Reset() {
	if wt == nil {
		return
	}
	wt.mu.Lock()
	wt.head = 0
	wt.size = 0
	wt.seq = 0
	wt.mu.Unlock()
}
