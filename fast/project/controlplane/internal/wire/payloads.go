package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	// ErrShortPayload indicates that a binary payload ended before all required fields were read.
	ErrShortPayload = errors.New("wire: truncated payload")
	// ErrLengthOverflow indicates that a length-prefixed field exceeds the remaining payload or frame cap.
	ErrLengthOverflow = errors.New("wire: length-prefixed field out of bounds")
)

// ByteWriter encodes little-endian primitive and length-prefixed binary fields.
type ByteWriter struct {
	buf []byte
}

// NewByteWriter creates a ByteWriter with an initial capacity hint.
func NewByteWriter(capHint int) *ByteWriter {
	if capHint < 0 {
		capHint = 0
	}
	return &ByteWriter{buf: make([]byte, 0, capHint)}
}

// Reset clears the buffer while retaining its underlying capacity.
func (w *ByteWriter) Reset() {
	w.buf = w.buf[:0]
}

// Len returns the number of encoded bytes written so far.
func (w *ByteWriter) Len() int {
	return len(w.buf)
}

// Out returns the encoded byte slice.
func (w *ByteWriter) Out() []byte {
	return w.buf
}

// Uint8 appends a single byte.
func (w *ByteWriter) Uint8(v uint8) {
	w.buf = append(w.buf, v)
}

// Bool appends a boolean encoded as 0 (false) or 1 (true).
func (w *ByteWriter) Bool(v bool) {
	if v {
		w.buf = append(w.buf, 1)
		return
	}
	w.buf = append(w.buf, 0)
}

// Uint16 appends a little-endian uint16.
func (w *ByteWriter) Uint16(v uint16) {
	var tmp [2]byte
	binary.LittleEndian.PutUint16(tmp[:], v)
	w.buf = append(w.buf, tmp[:]...)
}

// Uint32 appends a little-endian uint32.
func (w *ByteWriter) Uint32(v uint32) {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	w.buf = append(w.buf, tmp[:]...)
}

// Uint64 appends a little-endian uint64.
func (w *ByteWriter) Uint64(v uint64) {
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], v)
	w.buf = append(w.buf, tmp[:]...)
}

// Int64 appends a little-endian two's-complement int64.
func (w *ByteWriter) Int64(v int64) {
	w.Uint64(uint64(v))
}

// Bytes appends a uint32 little-endian length prefix followed by the raw bytes.
func (w *ByteWriter) Bytes(b []byte) {
	w.Uint32(uint32(len(b)))
	w.buf = append(w.buf, b...)
}

// String appends a uint32 little-endian length prefix followed by the UTF-8/raw string bytes.
func (w *ByteWriter) String(s string) {
	w.Uint32(uint32(len(s)))
	w.buf = append(w.buf, s...)
}

// ByteReader decodes bounds-checked little-endian primitive and length-prefixed binary fields.
type ByteReader struct {
	buf []byte
	off int
}

// NewByteReader wraps raw payload bytes for bounds-checked sequential decoding.
func NewByteReader(raw []byte) *ByteReader {
	return &ByteReader{buf: raw, off: 0}
}

// Remaining returns the number of unread bytes in the reader.
func (r *ByteReader) Remaining() int {
	return len(r.buf) - r.off
}

// Offset returns the current read cursor position.
func (r *ByteReader) Offset() int {
	return r.off
}

// Uint8 reads a single byte.
func (r *ByteReader) Uint8() (uint8, error) {
	if r.Remaining() < 1 {
		return 0, ErrShortPayload
	}
	v := r.buf[r.off]
	r.off++
	return v, nil
}

// Bool reads a single byte and interprets any non-zero value as true.
func (r *ByteReader) Bool() (bool, error) {
	v, err := r.Uint8()
	if err != nil {
		return false, err
	}
	return v != 0, nil
}

// Uint16 reads a little-endian uint16.
func (r *ByteReader) Uint16() (uint16, error) {
	if r.Remaining() < 2 {
		return 0, ErrShortPayload
	}
	v := binary.LittleEndian.Uint16(r.buf[r.off : r.off+2])
	r.off += 2
	return v, nil
}

// Uint32 reads a little-endian uint32.
func (r *ByteReader) Uint32() (uint32, error) {
	if r.Remaining() < 4 {
		return 0, ErrShortPayload
	}
	v := binary.LittleEndian.Uint32(r.buf[r.off : r.off+4])
	r.off += 4
	return v, nil
}

// Uint64 reads a little-endian uint64.
func (r *ByteReader) Uint64() (uint64, error) {
	if r.Remaining() < 8 {
		return 0, ErrShortPayload
	}
	v := binary.LittleEndian.Uint64(r.buf[r.off : r.off+8])
	r.off += 8
	return v, nil
}

// Int64 reads a little-endian int64.
func (r *ByteReader) Int64() (int64, error) {
	v, err := r.Uint64()
	if err != nil {
		return 0, err
	}
	return int64(v), nil
}

// Bytes reads a uint32 length-prefixed byte slice, returning an owned copy.
func (r *ByteReader) Bytes() ([]byte, error) {
	n, err := r.Uint32()
	if err != nil {
		return nil, err
	}
	if n > MaxFramePayloadBytes || uint64(n) > uint64(r.Remaining()) {
		return nil, fmt.Errorf("%w: need %d bytes, have %d", ErrLengthOverflow, n, r.Remaining())
	}
	out := make([]byte, int(n))
	copy(out, r.buf[r.off:r.off+int(n)])
	r.off += int(n)
	return out, nil
}

// String reads a uint32 length-prefixed string.
func (r *ByteReader) String() (string, error) {
	n, err := r.Uint32()
	if err != nil {
		return "", err
	}
	if n > MaxFramePayloadBytes || uint64(n) > uint64(r.Remaining()) {
		return "", fmt.Errorf("%w: need %d bytes, have %d", ErrLengthOverflow, n, r.Remaining())
	}
	s := string(r.buf[r.off : r.off+int(n)])
	r.off += int(n)
	return s, nil
}

// BranchForkReq is the binary payload for OpBranchFork.
type BranchForkReq struct {
	ParentBranch uint64
	ForkGroupID  uint64
	FenceEpoch   uint64
}

func (m BranchForkReq) Encode() []byte {
	w := NewByteWriter(24)
	w.Uint64(m.ParentBranch)
	w.Uint64(m.ForkGroupID)
	w.Uint64(m.FenceEpoch)
	return w.Out()
}

func DecodeBranchForkReq(raw []byte) (BranchForkReq, error) {
	r := NewByteReader(raw)
	var m BranchForkReq
	var err error
	if m.ParentBranch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.ForkGroupID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// BranchForkResp is the binary response payload for OpBranchFork.
type BranchForkResp struct {
	Status    uint16
	NewBranch uint64
	StateHash uint64
}

func (m BranchForkResp) Encode() []byte {
	w := NewByteWriter(18)
	w.Uint16(m.Status)
	w.Uint64(m.NewBranch)
	w.Uint64(m.StateHash)
	return w.Out()
}

func DecodeBranchForkResp(raw []byte) (BranchForkResp, error) {
	r := NewByteReader(raw)
	var m BranchForkResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.NewBranch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.StateHash, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// BranchCommitReq is the binary payload for OpBranchCommit.
type BranchCommitReq struct {
	ForkGroupID   uint64
	WinningBranch uint64
	FenceEpoch    uint64
}

func (m BranchCommitReq) Encode() []byte {
	w := NewByteWriter(24)
	w.Uint64(m.ForkGroupID)
	w.Uint64(m.WinningBranch)
	w.Uint64(m.FenceEpoch)
	return w.Out()
}

func DecodeBranchCommitReq(raw []byte) (BranchCommitReq, error) {
	r := NewByteReader(raw)
	var m BranchCommitReq
	var err error
	if m.ForkGroupID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.WinningBranch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// StatusHashResp is the common status + canonical state hash + detail response payload.
type StatusHashResp struct {
	Status    uint16
	StateHash uint64
	DetailU64 uint64
}

func (m StatusHashResp) Encode() []byte {
	w := NewByteWriter(18)
	w.Uint16(m.Status)
	w.Uint64(m.StateHash)
	w.Uint64(m.DetailU64)
	return w.Out()
}

func DecodeStatusHashResp(raw []byte) (StatusHashResp, error) {
	r := NewByteReader(raw)
	var m StatusHashResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.StateHash, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.DetailU64, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// BranchAbortReq is the binary payload for OpBranchAbort.
type BranchAbortReq struct {
	BranchID   uint64
	FenceEpoch uint64
}

func (m BranchAbortReq) Encode() []byte {
	w := NewByteWriter(16)
	w.Uint64(m.BranchID)
	w.Uint64(m.FenceEpoch)
	return w.Out()
}

func DecodeBranchAbortReq(raw []byte) (BranchAbortReq, error) {
	r := NewByteReader(raw)
	var m BranchAbortReq
	var err error
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// KvPutReq is the binary payload for OpKvPut.
type KvPutReq struct {
	BranchID     uint64
	CapID        uint64
	FenceEpoch   uint64
	ControlTaint uint32
	ValueTaint   uint32
	Key          string
	Value        string
}

func (m KvPutReq) Encode() []byte {
	w := NewByteWriter(40 + len(m.Key) + len(m.Value))
	w.Uint64(m.BranchID)
	w.Uint64(m.CapID)
	w.Uint64(m.FenceEpoch)
	w.Uint32(m.ControlTaint)
	w.Uint32(m.ValueTaint)
	w.String(m.Key)
	w.String(m.Value)
	return w.Out()
}

func DecodeKvPutReq(raw []byte) (KvPutReq, error) {
	r := NewByteReader(raw)
	var m KvPutReq
	var err error
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.ControlTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.ValueTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.Key, err = r.String(); err != nil {
		return m, err
	}
	if m.Value, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// KvGetReq is the binary payload for OpKvGet.
type KvGetReq struct {
	BranchID   uint64
	CapID      uint64
	FenceEpoch uint64
	Key        string
}

func (m KvGetReq) Encode() []byte {
	w := NewByteWriter(28 + len(m.Key))
	w.Uint64(m.BranchID)
	w.Uint64(m.CapID)
	w.Uint64(m.FenceEpoch)
	w.String(m.Key)
	return w.Out()
}

func DecodeKvGetReq(raw []byte) (KvGetReq, error) {
	r := NewByteReader(raw)
	var m KvGetReq
	var err error
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.Key, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// KvGetResp is the binary response payload for OpKvGet.
type KvGetResp struct {
	Status uint16
	Found  bool
	Taint  uint32
	Value  string
}

func (m KvGetResp) Encode() []byte {
	w := NewByteWriter(11 + len(m.Value))
	w.Uint16(m.Status)
	w.Bool(m.Found)
	w.Uint32(m.Taint)
	w.String(m.Value)
	return w.Out()
}

func DecodeKvGetResp(raw []byte) (KvGetResp, error) {
	r := NewByteReader(raw)
	var m KvGetResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.Found, err = r.Bool(); err != nil {
		return m, err
	}
	if m.Taint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.Value, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// VfsWriteReq is the binary payload for OpVfsWrite.
type VfsWriteReq struct {
	BranchID     uint64
	CapID        uint64
	FenceEpoch   uint64
	ControlTaint uint32
	ContentTaint uint32
	Path         string
	Content      string
}

func (m VfsWriteReq) Encode() []byte {
	w := NewByteWriter(40 + len(m.Path) + len(m.Content))
	w.Uint64(m.BranchID)
	w.Uint64(m.CapID)
	w.Uint64(m.FenceEpoch)
	w.Uint32(m.ControlTaint)
	w.Uint32(m.ContentTaint)
	w.String(m.Path)
	w.String(m.Content)
	return w.Out()
}

func DecodeVfsWriteReq(raw []byte) (VfsWriteReq, error) {
	r := NewByteReader(raw)
	var m VfsWriteReq
	var err error
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.ControlTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.ContentTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.Path, err = r.String(); err != nil {
		return m, err
	}
	if m.Content, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// VfsReadReq is the binary payload for OpVfsRead.
type VfsReadReq struct {
	BranchID   uint64
	CapID      uint64
	FenceEpoch uint64
	Path       string
}

func (m VfsReadReq) Encode() []byte {
	w := NewByteWriter(28 + len(m.Path))
	w.Uint64(m.BranchID)
	w.Uint64(m.CapID)
	w.Uint64(m.FenceEpoch)
	w.String(m.Path)
	return w.Out()
}

func DecodeVfsReadReq(raw []byte) (VfsReadReq, error) {
	r := NewByteReader(raw)
	var m VfsReadReq
	var err error
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.Path, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// VfsReadResp is the binary response payload for OpVfsRead.
type VfsReadResp struct {
	Status  uint16
	Taint   uint32
	Content string
}

func (m VfsReadResp) Encode() []byte {
	w := NewByteWriter(10 + len(m.Content))
	w.Uint16(m.Status)
	w.Uint32(m.Taint)
	w.String(m.Content)
	return w.Out()
}

func DecodeVfsReadResp(raw []byte) (VfsReadResp, error) {
	r := NewByteReader(raw)
	var m VfsReadResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.Taint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.Content, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// EffectStageReq is the binary payload for OpEffectStage.
type EffectStageReq struct {
	WorkflowID     uint64
	BranchID       uint64
	StepSeq        uint64
	FenceEpoch     uint64
	CapID          uint64
	EffectClass    uint8
	ControlTaint   uint32
	PayloadTaint   uint32
	CostMicroUnits uint64
	SinkName       string
	Payload        string
	CompPayload    string
}

func (m EffectStageReq) Encode() []byte {
	w := NewByteWriter(69 + len(m.SinkName) + len(m.Payload) + len(m.CompPayload))
	w.Uint64(m.WorkflowID)
	w.Uint64(m.BranchID)
	w.Uint64(m.StepSeq)
	w.Uint64(m.FenceEpoch)
	w.Uint64(m.CapID)
	w.Uint8(m.EffectClass)
	w.Uint32(m.ControlTaint)
	w.Uint32(m.PayloadTaint)
	w.Uint64(m.CostMicroUnits)
	w.String(m.SinkName)
	w.String(m.Payload)
	w.String(m.CompPayload)
	return w.Out()
}

func DecodeEffectStageReq(raw []byte) (EffectStageReq, error) {
	r := NewByteReader(raw)
	var m EffectStageReq
	var err error
	if m.WorkflowID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.BranchID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.StepSeq, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.EffectClass, err = r.Uint8(); err != nil {
		return m, err
	}
	if m.ControlTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.PayloadTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.CostMicroUnits, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.SinkName, err = r.String(); err != nil {
		return m, err
	}
	if m.Payload, err = r.String(); err != nil {
		return m, err
	}
	if m.CompPayload, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// EffectStageResp is the binary response payload for OpEffectStage.
type EffectStageResp struct {
	Status      uint16
	EffectID    uint64
	EffectState uint8
}

func (m EffectStageResp) Encode() []byte {
	w := NewByteWriter(11)
	w.Uint16(m.Status)
	w.Uint64(m.EffectID)
	w.Uint8(m.EffectState)
	return w.Out()
}

func DecodeEffectStageResp(raw []byte) (EffectStageResp, error) {
	r := NewByteReader(raw)
	var m EffectStageResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.EffectID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.EffectState, err = r.Uint8(); err != nil {
		return m, err
	}
	return m, nil
}

// EffectOpReq is the binary payload for OpEffectDispatch, OpEffectAck, and OpEffectCompensate.
type EffectOpReq struct {
	EffectID     uint64
	FenceEpoch   uint64
	SinkObserved bool
}

func (m EffectOpReq) Encode() []byte {
	w := NewByteWriter(17)
	w.Uint64(m.EffectID)
	w.Uint64(m.FenceEpoch)
	w.Bool(m.SinkObserved)
	return w.Out()
}

func DecodeEffectOpReq(raw []byte) (EffectOpReq, error) {
	r := NewByteReader(raw)
	var m EffectOpReq
	var err error
	if m.EffectID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.SinkObserved, err = r.Bool(); err != nil {
		return m, err
	}
	return m, nil
}

// CapDelegateReq is the binary payload for OpCapDelegate.
type CapDelegateReq struct {
	ParentCapID  uint64
	ChildBranch  uint64
	Perms        uint32
	MaxSinkTaint uint32
	Budget       uint64
	ExpiresAtNs  int64
	FenceEpoch   uint64
	PathPrefix   string
	SinkPrefix   string
}

func (m CapDelegateReq) Encode() []byte {
	w := NewByteWriter(56 + len(m.PathPrefix) + len(m.SinkPrefix))
	w.Uint64(m.ParentCapID)
	w.Uint64(m.ChildBranch)
	w.Uint32(m.Perms)
	w.Uint32(m.MaxSinkTaint)
	w.Uint64(m.Budget)
	w.Int64(m.ExpiresAtNs)
	w.Uint64(m.FenceEpoch)
	w.String(m.PathPrefix)
	w.String(m.SinkPrefix)
	return w.Out()
}

func DecodeCapDelegateReq(raw []byte) (CapDelegateReq, error) {
	r := NewByteReader(raw)
	var m CapDelegateReq
	var err error
	if m.ParentCapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.ChildBranch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.Perms, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.MaxSinkTaint, err = r.Uint32(); err != nil {
		return m, err
	}
	if m.Budget, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.ExpiresAtNs, err = r.Int64(); err != nil {
		return m, err
	}
	if m.FenceEpoch, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.PathPrefix, err = r.String(); err != nil {
		return m, err
	}
	if m.SinkPrefix, err = r.String(); err != nil {
		return m, err
	}
	return m, nil
}

// CapDelegateResp is the binary response payload for OpCapDelegate.
type CapDelegateResp struct {
	Status     uint16
	ChildCapID uint64
	MacTag     uint64
}

func (m CapDelegateResp) Encode() []byte {
	w := NewByteWriter(18)
	w.Uint16(m.Status)
	w.Uint64(m.ChildCapID)
	w.Uint64(m.MacTag)
	return w.Out()
}

func DecodeCapDelegateResp(raw []byte) (CapDelegateResp, error) {
	r := NewByteReader(raw)
	var m CapDelegateResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.ChildCapID, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.MacTag, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// StatsResp is the binary response payload for OpStatsQuery.
type StatsResp struct {
	Status            uint16
	ActiveBranches    uint64
	CommittedBranches uint64
	AbortedBranches   uint64
	StagedEffects     uint64
	CommittedEffects  uint64
	BlockedDuplicates uint64
	TaintViolations   uint64
	WalLSN            uint64
	StateHash         uint64
}

func (m StatsResp) Encode() []byte {
	w := NewByteWriter(74)
	w.Uint16(m.Status)
	w.Uint64(m.ActiveBranches)
	w.Uint64(m.CommittedBranches)
	w.Uint64(m.AbortedBranches)
	w.Uint64(m.StagedEffects)
	w.Uint64(m.CommittedEffects)
	w.Uint64(m.BlockedDuplicates)
	w.Uint64(m.TaintViolations)
	w.Uint64(m.WalLSN)
	w.Uint64(m.StateHash)
	return w.Out()
}

func DecodeStatsResp(raw []byte) (StatsResp, error) {
	r := NewByteReader(raw)
	var m StatsResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	if m.ActiveBranches, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CommittedBranches, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.AbortedBranches, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.StagedEffects, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.CommittedEffects, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.BlockedDuplicates, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.TaintViolations, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.WalLSN, err = r.Uint64(); err != nil {
		return m, err
	}
	if m.StateHash, err = r.Uint64(); err != nil {
		return m, err
	}
	return m, nil
}

// BatchItem is one sub-operation inside a BatchReq.
type BatchItem struct {
	Opcode  uint16
	Payload []byte
}

// BatchReq is the binary payload for OpBatch.
type BatchReq struct {
	Items []BatchItem
}

func (m BatchReq) Encode() []byte {
	est := 4
	for _, it := range m.Items {
		est += 6 + len(it.Payload)
	}
	w := NewByteWriter(est)
	w.Uint32(uint32(len(m.Items)))
	for _, it := range m.Items {
		w.Uint16(it.Opcode)
		w.Bytes(it.Payload)
	}
	return w.Out()
}

func DecodeBatchReq(raw []byte) (BatchReq, error) {
	r := NewByteReader(raw)
	var m BatchReq
	count, err := r.Uint32()
	if err != nil {
		return m, err
	}
	// Each BatchItem requires at least 2 bytes (opcode) + 4 bytes (payload len).
	if uint64(count)*6 > uint64(r.Remaining()) {
		return m, fmt.Errorf("%w: batch item count %d exceeds remaining %d bytes", ErrLengthOverflow, count, r.Remaining())
	}
	if count > 0 {
		m.Items = make([]BatchItem, 0, int(count))
		for i := uint32(0); i < count; i++ {
			op, err := r.Uint16()
			if err != nil {
				return m, err
			}
			pl, err := r.Bytes()
			if err != nil {
				return m, err
			}
			m.Items = append(m.Items, BatchItem{Opcode: op, Payload: pl})
		}
	}
	return m, nil
}

// BatchResp is the binary response payload for OpBatch.
type BatchResp struct {
	Status    uint16
	Responses [][]byte
}

func (m BatchResp) Encode() []byte {
	est := 6
	for _, resp := range m.Responses {
		est += 4 + len(resp)
	}
	w := NewByteWriter(est)
	w.Uint16(m.Status)
	w.Uint32(uint32(len(m.Responses)))
	for _, resp := range m.Responses {
		w.Bytes(resp)
	}
	return w.Out()
}

func DecodeBatchResp(raw []byte) (BatchResp, error) {
	r := NewByteReader(raw)
	var m BatchResp
	var err error
	if m.Status, err = r.Uint16(); err != nil {
		return m, err
	}
	count, err := r.Uint32()
	if err != nil {
		return m, err
	}
	// Each response entry requires at least a 4-byte length prefix.
	if uint64(count)*4 > uint64(r.Remaining()) {
		return m, fmt.Errorf("%w: batch response count %d exceeds remaining %d bytes", ErrLengthOverflow, count, r.Remaining())
	}
	if count > 0 {
		m.Responses = make([][]byte, 0, int(count))
		for i := uint32(0); i < count; i++ {
			pl, err := r.Bytes()
			if err != nil {
				return m, err
			}
			m.Responses = append(m.Responses, pl)
		}
	}
	return m, nil
}

// OpcodeName returns the canonical human-readable name for a wire opcode.
func OpcodeName(op uint16) string {
	switch op {
	case OpPing:
		return "PING"
	case OpPong:
		return "PONG"
	case OpBranchFork:
		return "BRANCH_FORK"
	case OpBranchCommit:
		return "BRANCH_COMMIT"
	case OpBranchAbort:
		return "BRANCH_ABORT"
	case OpBranchMerge:
		return "BRANCH_MERGE"
	case OpBranchDiff:
		return "BRANCH_DIFF"
	case OpKvPut:
		return "KV_PUT"
	case OpKvGet:
		return "KV_GET"
	case OpKvDelete:
		return "KV_DELETE"
	case OpVfsWrite:
		return "VFS_WRITE"
	case OpVfsRead:
		return "VFS_READ"
	case OpEffectStage:
		return "EFFECT_STAGE"
	case OpEffectDispatch:
		return "EFFECT_DISPATCH"
	case OpEffectAck:
		return "EFFECT_ACK"
	case OpEffectCompensate:
		return "EFFECT_COMPENSATE"
	case OpCapDelegate:
		return "CAP_DELEGATE"
	case OpCapRevoke:
		return "CAP_REVOKE"
	case OpIfcCheck:
		return "IFC_CHECK"
	case OpSnapshotState:
		return "SNAPSHOT_STATE"
	case OpWalFlush:
		return "WAL_FLUSH"
	case OpBatch:
		return "BATCH"
	case OpInjectFault:
		return "INJECT_FAULT"
	case OpStatsQuery:
		return "STATS_QUERY"
	case OpShutdown:
		return "SHUTDOWN"
	default:
		return fmt.Sprintf("UNKNOWN_OPCODE(%d)", op)
	}
}

// StatusName returns the canonical human-readable name for a wire status code,
// matching C++20 verifork::status_name.
func StatusName(st uint16) string {
	switch st {
	case StatusOk:
		return "OK"
	case StatusInvalidArgument:
		return "INVALID_ARGUMENT"
	case StatusNotFound:
		return "NOT_FOUND"
	case StatusAlreadyExists:
		return "ALREADY_EXISTS"
	case StatusBranchNotActive:
		return "BRANCH_NOT_ACTIVE"
	case StatusBranchConflict:
		return "BRANCH_CONFLICT"
	case StatusCapabilityDenied:
		return "CAPABILITY_DENIED"
	case StatusTaintViolation:
		return "TAINT_VIOLATION"
	case StatusBudgetExceeded:
		return "BUDGET_EXCEEDED"
	case StatusFencedStaleEpoch:
		return "FENCED_STALE_EPOCH"
	case StatusEffectDuplicateBlocked:
		return "EFFECT_DUPLICATE_BLOCKED"
	case StatusEffectNeedsEvidence:
		return "EFFECT_NEEDS_EVIDENCE"
	case StatusEffectQuarantined:
		return "EFFECT_QUARANTINED"
	case StatusChecksumMismatch:
		return "CHECKSUM_MISMATCH"
	case StatusCorruptWal:
		return "CORRUPT_WAL"
	case StatusIoError:
		return "IO_ERROR"
	case StatusInternalError:
		return "INTERNAL_ERROR"
	case StatusQuotaExceeded:
		return "QUOTA_EXCEEDED"
	case StatusRevoked:
		return "REVOKED"
	default:
		return fmt.Sprintf("UNKNOWN_STATUS(%d)", st)
	}
}
