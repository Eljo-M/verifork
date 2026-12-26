package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

const (
	WireMagic            uint32 = 0x56464B31 // "VFK1"
	WireVersion          uint16 = 1
	FrameHeaderSize             = 24
	FrameTrailerSize            = 4
	MaxFramePayloadBytes uint32 = 16 * 1024 * 1024 // 16 MiB DoS guard
)

const (
	FlagNone        uint16 = 0x0000
	FlagIsBatch     uint16 = 0x0001
	FlagHasTraceCtx uint16 = 0x0002
	FlagIsError     uint16 = 0x0004
	FlagFenced      uint16 = 0x0008
)

const (
	OpPing             uint16 = 1
	OpPong             uint16 = 2
	OpBranchFork       uint16 = 3
	OpBranchCommit     uint16 = 4
	OpBranchAbort      uint16 = 5
	OpBranchMerge      uint16 = 6
	OpBranchDiff       uint16 = 7
	OpKvPut            uint16 = 8
	OpKvGet            uint16 = 9
	OpKvDelete         uint16 = 10
	OpVfsWrite         uint16 = 11
	OpVfsRead          uint16 = 12
	OpEffectStage      uint16 = 13
	OpEffectDispatch   uint16 = 14
	OpEffectAck        uint16 = 15
	OpEffectCompensate uint16 = 16
	OpCapDelegate      uint16 = 17
	OpCapRevoke        uint16 = 18
	OpIfcCheck         uint16 = 19
	OpSnapshotState    uint16 = 20
	OpWalFlush         uint16 = 21
	OpBatch            uint16 = 22
	OpInjectFault      uint16 = 23
	OpStatsQuery       uint16 = 24
	OpShutdown         uint16 = 25
)

const (
	StatusOk                     uint16 = 0
	StatusInvalidArgument        uint16 = 1
	StatusNotFound               uint16 = 2
	StatusAlreadyExists          uint16 = 3
	StatusBranchNotActive        uint16 = 4
	StatusBranchConflict         uint16 = 5
	StatusCapabilityDenied       uint16 = 6
	StatusTaintViolation         uint16 = 7
	StatusBudgetExceeded         uint16 = 8
	StatusFencedStaleEpoch       uint16 = 9
	StatusEffectDuplicateBlocked uint16 = 10
	StatusEffectNeedsEvidence    uint16 = 11
	StatusEffectQuarantined      uint16 = 12
	StatusChecksumMismatch       uint16 = 13
	StatusCorruptWal             uint16 = 14
	StatusIoError                uint16 = 15
	StatusInternalError          uint16 = 16
	StatusQuotaExceeded          uint16 = 17
	StatusRevoked                uint16 = 18
)

var (
	castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

	ErrInvalidMagic     = errors.New("wire: invalid magic")
	ErrUnsupportedVer   = errors.New("wire: unsupported version")
	ErrPayloadTooLarge  = errors.New("wire: payload exceeds 16 MiB limit")
	ErrChecksumMismatch = errors.New("wire: CRC32C checksum mismatch")
	ErrShortFrame       = errors.New("wire: frame truncated")
)

// FrameHeader mirrors C++20 verifork::FrameHeader (exact 24-byte little-endian layout).
type FrameHeader struct {
	Magic      uint32
	Version    uint16
	Flags      uint16
	Opcode     uint16
	Reserved   uint16
	PayloadLen uint32
	RequestID  uint64
}

type Frame struct {
	Header  FrameHeader
	Payload []byte
	CRC32C  uint32
}

func ComputeCRC32C(parts ...[]byte) uint32 {
	var c uint32
	for _, p := range parts {
		if len(p) > 0 {
			c = crc32.Update(c, castagnoliTable, p)
		}
	}
	return c
}

func EncodeFrame(opcode uint16, flags uint16, requestID uint64, payload []byte) ([]byte, error) {
	if uint64(len(payload)) > uint64(MaxFramePayloadBytes) {
		return nil, ErrPayloadTooLarge
	}
	total := FrameHeaderSize + len(payload) + FrameTrailerSize
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], WireMagic)
	binary.LittleEndian.PutUint16(buf[4:6], WireVersion)
	binary.LittleEndian.PutUint16(buf[6:8], flags)
	binary.LittleEndian.PutUint16(buf[8:10], opcode)
	binary.LittleEndian.PutUint16(buf[10:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(payload)))
	binary.LittleEndian.PutUint64(buf[16:24], requestID)
	copy(buf[24:24+len(payload)], payload)
	checksum := ComputeCRC32C(buf[0 : 24+len(payload)])
	binary.LittleEndian.PutUint32(buf[24+len(payload):total], checksum)
	return buf, nil
}

func DecodeFrame(raw []byte) (*Frame, error) {
	if len(raw) < FrameHeaderSize+FrameTrailerSize {
		return nil, ErrShortFrame
	}
	h := FrameHeader{
		Magic:      binary.LittleEndian.Uint32(raw[0:4]),
		Version:    binary.LittleEndian.Uint16(raw[4:6]),
		Flags:      binary.LittleEndian.Uint16(raw[6:8]),
		Opcode:     binary.LittleEndian.Uint16(raw[8:10]),
		Reserved:   binary.LittleEndian.Uint16(raw[10:12]),
		PayloadLen: binary.LittleEndian.Uint32(raw[12:16]),
		RequestID:  binary.LittleEndian.Uint64(raw[16:24]),
	}
	if h.Magic != WireMagic {
		return nil, fmt.Errorf("%w: got 0x%08x", ErrInvalidMagic, h.Magic)
	}
	if h.Version != WireVersion {
		return nil, fmt.Errorf("%w: got %d", ErrUnsupportedVer, h.Version)
	}
	if h.PayloadLen > MaxFramePayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	expectedLen := FrameHeaderSize + int(h.PayloadLen) + FrameTrailerSize
	if len(raw) < expectedLen {
		return nil, ErrShortFrame
	}
	gotCRC := binary.LittleEndian.Uint32(raw[FrameHeaderSize+int(h.PayloadLen) : expectedLen])
	wantCRC := ComputeCRC32C(raw[0 : FrameHeaderSize+int(h.PayloadLen)])
	if gotCRC != wantCRC {
		return nil, fmt.Errorf("%w: got 0x%08x want 0x%08x", ErrChecksumMismatch, gotCRC, wantCRC)
	}
	payload := make([]byte, h.PayloadLen)
	copy(payload, raw[FrameHeaderSize:FrameHeaderSize+int(h.PayloadLen)])
	return &Frame{
		Header:  h,
		Payload: payload,
		CRC32C:  gotCRC,
	}, nil
}

func ReadFrame(r io.Reader) (*Frame, []byte, error) {
	var hdrBuf [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return nil, nil, err
	}
	magic := binary.LittleEndian.Uint32(hdrBuf[0:4])
	if magic != WireMagic {
		return nil, nil, fmt.Errorf("%w: got 0x%08x", ErrInvalidMagic, magic)
	}
	ver := binary.LittleEndian.Uint16(hdrBuf[4:6])
	if ver != WireVersion {
		return nil, nil, fmt.Errorf("%w: got %d", ErrUnsupportedVer, ver)
	}
	payloadLen := binary.LittleEndian.Uint32(hdrBuf[12:16])
	if payloadLen > MaxFramePayloadBytes {
		return nil, nil, ErrPayloadTooLarge
	}
	raw := make([]byte, FrameHeaderSize+int(payloadLen)+FrameTrailerSize)
	copy(raw[0:FrameHeaderSize], hdrBuf[:])
	if _, err := io.ReadFull(r, raw[FrameHeaderSize:]); err != nil {
		return nil, nil, err
	}
	f, err := DecodeFrame(raw)
	if err != nil {
		return nil, raw, err
	}
	return f, raw, nil
}

func WriteFrame(w io.Writer, opcode uint16, flags uint16, requestID uint64, payload []byte) ([]byte, error) {
	raw, err := EncodeFrame(opcode, flags, requestID, payload)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
