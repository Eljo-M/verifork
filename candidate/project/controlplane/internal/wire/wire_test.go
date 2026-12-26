package wire

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"
)

func TestComputeCRC32CKnownVector(t *testing.T) {
	// Standard iSCSI / Castagnoli CRC32C check value for ASCII "123456789".
	const want uint32 = 0xE3069283

	gotSingle := ComputeCRC32C([]byte("123456789"))
	if gotSingle != want {
		t.Fatalf("ComputeCRC32C single chunk: got 0x%08x, want 0x%08x", gotSingle, want)
	}

	// Verify incremental multi-part hashing produces the exact same checksum.
	gotSplit := ComputeCRC32C([]byte("123"), nil, []byte("45"), []byte{}, []byte("6789"))
	if gotSplit != want {
		t.Fatalf("ComputeCRC32C multi-part: got 0x%08x, want 0x%08x", gotSplit, want)
	}
}

func TestFrameEncodeDecodeRoundTrip(t *testing.T) {
	payloads := [][]byte{
		nil,
		[]byte{},
		[]byte("hello verifork"),
		bytes.Repeat([]byte{0xA5, 0x5A, 0x00, 0xFF}, 256),
	}
	for i, pl := range payloads {
		opcode := uint16(OpPing + uint16(i))
		flags := FlagHasTraceCtx | FlagFenced
		reqID := uint64(0x1122334455667788) + uint64(i)

		raw, err := EncodeFrame(opcode, flags, reqID, pl)
		if err != nil {
			t.Fatalf("case %d: EncodeFrame failed: %v", i, err)
		}
		wantLen := FrameHeaderSize + len(pl) + FrameTrailerSize
		if len(raw) != wantLen {
			t.Fatalf("case %d: raw len=%d, want %d", i, len(raw), wantLen)
		}

		frame, err := DecodeFrame(raw)
		if err != nil {
			t.Fatalf("case %d: DecodeFrame failed: %v", i, err)
		}
		if frame.Header.Magic != WireMagic {
			t.Fatalf("case %d: magic=0x%08x, want 0x%08x", i, frame.Header.Magic, WireMagic)
		}
		if frame.Header.Version != WireVersion {
			t.Fatalf("case %d: version=%d, want %d", i, frame.Header.Version, WireVersion)
		}
		if frame.Header.Flags != flags {
			t.Fatalf("case %d: flags=0x%04x, want 0x%04x", i, frame.Header.Flags, flags)
		}
		if frame.Header.Opcode != opcode {
			t.Fatalf("case %d: opcode=%d, want %d", i, frame.Header.Opcode, opcode)
		}
		if frame.Header.Reserved != 0 {
			t.Fatalf("case %d: reserved=%d, want 0", i, frame.Header.Reserved)
		}
		if frame.Header.PayloadLen != uint32(len(pl)) {
			t.Fatalf("case %d: payload_len=%d, want %d", i, frame.Header.PayloadLen, len(pl))
		}
		if frame.Header.RequestID != reqID {
			t.Fatalf("case %d: request_id=0x%x, want 0x%x", i, frame.Header.RequestID, reqID)
		}
		if !bytes.Equal(frame.Payload, pl) {
			t.Fatalf("case %d: payload mismatch", i)
		}
	}
}

func TestReadWriteFrameOverPipe(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()

	type msg struct {
		opcode uint16
		flags  uint16
		reqID  uint64
		body   []byte
	}
	msgs := []msg{
		{OpPing, FlagNone, 1, nil},
		{OpBranchFork, FlagFenced, 2, (BranchForkReq{ParentBranch: 1, ForkGroupID: 42, FenceEpoch: 7}).Encode()},
		{OpKvPut, FlagHasTraceCtx, 3, (KvPutReq{BranchID: 2, CapID: 9, FenceEpoch: 7, ControlTaint: 1, ValueTaint: 4, Key: "k", Value: "v"}).Encode()},
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer pw.Close()
		for _, m := range msgs {
			if _, err := WriteFrame(pw, m.opcode, m.flags, m.reqID, m.body); err != nil {
				errCh <- err
				return
			}
		}
	}()

	for i, want := range msgs {
		got, raw, err := ReadFrame(pr)
		if err != nil {
			t.Fatalf("msg %d: ReadFrame failed: %v", i, err)
		}
		if len(raw) != FrameHeaderSize+len(want.body)+FrameTrailerSize {
			t.Fatalf("msg %d: unexpected raw size %d", i, len(raw))
		}
		if got.Header.Opcode != want.opcode || got.Header.Flags != want.flags || got.Header.RequestID != want.reqID {
			t.Fatalf("msg %d: header mismatch: got %+v", i, got.Header)
		}
		if !bytes.Equal(got.Payload, want.body) {
			t.Fatalf("msg %d: payload mismatch", i)
		}
	}

	// Next read must return EOF cleanly.
	if _, _, err := ReadFrame(pr); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF after stream end, got %v", err)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("writer goroutine error: %v", err)
	}
}

func TestFrameBitFlipCRCRejection(t *testing.T) {
	raw, err := EncodeFrame(OpKvPut, FlagFenced, 99, []byte("critical-payload-bytes"))
	if err != nil {
		t.Fatalf("EncodeFrame failed: %v", err)
	}

	// Flip a bit in header (flags), payload, and trailer CRC.
	flipOffsets := []int{6, FrameHeaderSize + 3, len(raw) - 1}
	for _, off := range flipOffsets {
		corrupt := make([]byte, len(raw))
		copy(corrupt, raw)
		corrupt[off] ^= 0x01

		if _, err := DecodeFrame(corrupt); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("offset %d: DecodeFrame err=%v, want ErrChecksumMismatch", off, err)
		}
		if _, _, err := ReadFrame(bytes.NewReader(corrupt)); !errors.Is(err, ErrChecksumMismatch) {
			t.Fatalf("offset %d: ReadFrame err=%v, want ErrChecksumMismatch", off, err)
		}
	}
}

func TestFrameMagicVersionAndPayloadCapRejection(t *testing.T) {
	base, err := EncodeFrame(OpPing, FlagNone, 1, []byte("ok"))
	if err != nil {
		t.Fatalf("EncodeFrame failed: %v", err)
	}

	// Bad magic.
	badMagic := make([]byte, len(base))
	copy(badMagic, base)
	binary.LittleEndian.PutUint32(badMagic[0:4], 0xDEADBEEF)
	if _, err := DecodeFrame(badMagic); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("DecodeFrame bad magic: got %v, want ErrInvalidMagic", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(badMagic)); !errors.Is(err, ErrInvalidMagic) {
		t.Fatalf("ReadFrame bad magic: got %v, want ErrInvalidMagic", err)
	}

	// Unsupported version.
	badVer := make([]byte, len(base))
	copy(badVer, base)
	binary.LittleEndian.PutUint16(badVer[4:6], WireVersion+1)
	if _, err := DecodeFrame(badVer); !errors.Is(err, ErrUnsupportedVer) {
		t.Fatalf("DecodeFrame bad version: got %v, want ErrUnsupportedVer", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(badVer)); !errors.Is(err, ErrUnsupportedVer) {
		t.Fatalf("ReadFrame bad version: got %v, want ErrUnsupportedVer", err)
	}

	// 16 MiB payload cap rejection on EncodeFrame.
	oversized := make([]byte, MaxFramePayloadBytes+1)
	if _, err := EncodeFrame(OpKvPut, FlagNone, 2, oversized); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("EncodeFrame oversized: got %v, want ErrPayloadTooLarge", err)
	}

	// 16 MiB payload cap rejection on DecodeFrame and ReadFrame via header PayloadLen.
	hdrCap := make([]byte, FrameHeaderSize+FrameTrailerSize)
	binary.LittleEndian.PutUint32(hdrCap[0:4], WireMagic)
	binary.LittleEndian.PutUint16(hdrCap[4:6], WireVersion)
	binary.LittleEndian.PutUint16(hdrCap[8:10], OpKvPut)
	binary.LittleEndian.PutUint32(hdrCap[12:16], MaxFramePayloadBytes+1)
	if _, err := DecodeFrame(hdrCap); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("DecodeFrame oversized header: got %v, want ErrPayloadTooLarge", err)
	}
	if _, _, err := ReadFrame(bytes.NewReader(hdrCap)); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("ReadFrame oversized header: got %v, want ErrPayloadTooLarge", err)
	}

	// Truncated frame rejection.
	if _, err := DecodeFrame(base[:FrameHeaderSize-1]); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("DecodeFrame short header: got %v, want ErrShortFrame", err)
	}
	if _, err := DecodeFrame(base[:len(base)-1]); !errors.Is(err, ErrShortFrame) {
		t.Fatalf("DecodeFrame short trailer: got %v, want ErrShortFrame", err)
	}
}

func TestByteWriterReaderPrimitivesAndBounds(t *testing.T) {
	w := NewByteWriter(64)
	w.Uint8(0xFE)
	w.Bool(true)
	w.Bool(false)
	w.Uint16(0xBEEF)
	w.Uint32(0x12345678)
	w.Uint64(0x0102030405060708)
	w.Int64(-987654321012345)
	w.String("verifork-utf8-λ")
	w.Bytes([]byte{0x00, 0x01, 0x02, 0xFF})

	r := NewByteReader(w.Out())
	if v, err := r.Uint8(); err != nil || v != 0xFE {
		t.Fatalf("Uint8: got 0x%x, %v", v, err)
	}
	if v, err := r.Bool(); err != nil || !v {
		t.Fatalf("Bool(true): got %v, %v", v, err)
	}
	if v, err := r.Bool(); err != nil || v {
		t.Fatalf("Bool(false): got %v, %v", v, err)
	}
	if v, err := r.Uint16(); err != nil || v != 0xBEEF {
		t.Fatalf("Uint16: got 0x%x, %v", v, err)
	}
	if v, err := r.Uint32(); err != nil || v != 0x12345678 {
		t.Fatalf("Uint32: got 0x%x, %v", v, err)
	}
	if v, err := r.Uint64(); err != nil || v != 0x0102030405060708 {
		t.Fatalf("Uint64: got 0x%x, %v", v, err)
	}
	if v, err := r.Int64(); err != nil || v != -987654321012345 {
		t.Fatalf("Int64: got %d, %v", v, err)
	}
	if v, err := r.String(); err != nil || v != "verifork-utf8-λ" {
		t.Fatalf("String: got %q, %v", v, err)
	}
	if v, err := r.Bytes(); err != nil || !bytes.Equal(v, []byte{0x00, 0x01, 0x02, 0xFF}) {
		t.Fatalf("Bytes: got %x, %v", v, err)
	}
	if r.Remaining() != 0 {
		t.Fatalf("Remaining=%d, want 0", r.Remaining())
	}

	// Exhausted reads must return ErrShortPayload.
	if _, err := r.Uint8(); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("exhausted Uint8: got %v, want ErrShortPayload", err)
	}
	if _, err := r.Uint16(); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("exhausted Uint16: got %v, want ErrShortPayload", err)
	}
	if _, err := r.Uint32(); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("exhausted Uint32: got %v, want ErrShortPayload", err)
	}
	if _, err := r.Uint64(); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("exhausted Uint64: got %v, want ErrShortPayload", err)
	}
	if _, err := r.Int64(); !errors.Is(err, ErrShortPayload) {
		t.Fatalf("exhausted Int64: got %v, want ErrShortPayload", err)
	}

	// Length prefix larger than remaining payload must return ErrLengthOverflow.
	var badLen [4]byte
	binary.LittleEndian.PutUint32(badLen[:], 100)
	if _, err := NewByteReader(badLen[:]).String(); !errors.Is(err, ErrLengthOverflow) {
		t.Fatalf("overflow String: got %v, want ErrLengthOverflow", err)
	}
	if _, err := NewByteReader(badLen[:]).Bytes(); !errors.Is(err, ErrLengthOverflow) {
		t.Fatalf("overflow Bytes: got %v, want ErrLengthOverflow", err)
	}

	// Reset check.
	w.Reset()
	if w.Len() != 0 {
		t.Fatalf("Len after Reset=%d, want 0", w.Len())
	}
}

func TestPayloadRoundTrips(t *testing.T) {
	t.Run("BranchForkReq", func(t *testing.T) {
		want := BranchForkReq{ParentBranch: 1, ForkGroupID: 1001, FenceEpoch: 77}
		got, err := DecodeBranchForkReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("BranchForkResp", func(t *testing.T) {
		want := BranchForkResp{Status: StatusOk, NewBranch: 42, StateHash: 0xCAFEBABE12345678}
		got, err := DecodeBranchForkResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("BranchCommitReq", func(t *testing.T) {
		want := BranchCommitReq{ForkGroupID: 1001, WinningBranch: 42, FenceEpoch: 78}
		got, err := DecodeBranchCommitReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("StatusHashResp", func(t *testing.T) {
		want := StatusHashResp{Status: StatusBranchConflict, StateHash: 0x9988776655443322, DetailU64: 555}
		got, err := DecodeStatusHashResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("BranchAbortReq", func(t *testing.T) {
		want := BranchAbortReq{BranchID: 43, FenceEpoch: 79}
		got, err := DecodeBranchAbortReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("KvPutReq", func(t *testing.T) {
		want := KvPutReq{
			BranchID:     42,
			CapID:        7,
			FenceEpoch:   80,
			ControlTaint: 0x05,
			ValueTaint:   0x12,
			Key:          "agent/session/token",
			Value:        "opaque-value-\x00-binary-safe",
		}
		got, err := DecodeKvPutReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("KvGetReq", func(t *testing.T) {
		want := KvGetReq{BranchID: 42, CapID: 7, FenceEpoch: 80, Key: "agent/session/token"}
		got, err := DecodeKvGetReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("KvGetResp", func(t *testing.T) {
		for _, want := range []KvGetResp{
			{Status: StatusOk, Found: true, Taint: 0x17, Value: "found-val"},
			{Status: StatusNotFound, Found: false, Taint: 0, Value: ""},
		} {
			got, err := DecodeKvGetResp(want.Encode())
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
		}
	})

	t.Run("VfsWriteReq", func(t *testing.T) {
		want := VfsWriteReq{
			BranchID:     42,
			CapID:        11,
			FenceEpoch:   81,
			ControlTaint: 0x01,
			ContentTaint: 0x40,
			Path:         "/workspace/plan.md",
			Content:      "# Plan\n1. Fork\n2. Verify\n",
		}
		got, err := DecodeVfsWriteReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("VfsReadReq", func(t *testing.T) {
		want := VfsReadReq{BranchID: 42, CapID: 11, FenceEpoch: 81, Path: "/workspace/plan.md"}
		got, err := DecodeVfsReadReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("VfsReadResp", func(t *testing.T) {
		want := VfsReadResp{Status: StatusOk, Taint: 0x41, Content: "file-bytes"}
		got, err := DecodeVfsReadResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("EffectStageReq", func(t *testing.T) {
		want := EffectStageReq{
			WorkflowID:     9001,
			BranchID:       42,
			StepSeq:        3,
			FenceEpoch:     82,
			CapID:          15,
			EffectClass:    2,
			ControlTaint:   0x04,
			PayloadTaint:   0x02,
			CostMicroUnits: 250000,
			SinkName:       "stripe.refund",
			Payload:        `{"charge":"ch_123"}`,
			CompPayload:    `{"revert":"ch_123"}`,
		}
		got, err := DecodeEffectStageReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("EffectStageResp", func(t *testing.T) {
		want := EffectStageResp{Status: StatusOk, EffectID: 7777, EffectState: 0}
		got, err := DecodeEffectStageResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("EffectOpReq", func(t *testing.T) {
		for _, obs := range []bool{false, true} {
			want := EffectOpReq{EffectID: 7777, FenceEpoch: 82, SinkObserved: obs}
			got, err := DecodeEffectOpReq(want.Encode())
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("got %+v (%v), want %+v", got, err, want)
			}
		}
	})

	t.Run("CapDelegateReq", func(t *testing.T) {
		want := CapDelegateReq{
			ParentCapID:  1,
			ChildBranch:  42,
			Perms:        0x03FF,
			MaxSinkTaint: 0x0007,
			Budget:       1000000,
			ExpiresAtNs:  1797022220000000000,
			FenceEpoch:   83,
			PathPrefix:   "/workspace/",
			SinkPrefix:   "http.get.",
		}
		got, err := DecodeCapDelegateReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("CapDelegateResp", func(t *testing.T) {
		want := CapDelegateResp{Status: StatusOk, ChildCapID: 19, MacTag: 0xABCDEF0123456789}
		got, err := DecodeCapDelegateResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("StatsResp", func(t *testing.T) {
		want := StatsResp{
			Status:            StatusOk,
			ActiveBranches:    4,
			CommittedBranches: 12,
			AbortedBranches:   3,
			StagedEffects:     5,
			CommittedEffects:  9,
			BlockedDuplicates: 2,
			TaintViolations:   1,
			WalLSN:            4096,
			StateHash:         0xFEEDFACECAFEBEEF,
		}
		got, err := DecodeStatsResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}
	})

	t.Run("BatchReq", func(t *testing.T) {
		want := BatchReq{
			Items: []BatchItem{
				{Opcode: OpBranchFork, Payload: (BranchForkReq{ParentBranch: 1, ForkGroupID: 2, FenceEpoch: 3}).Encode()},
				{Opcode: OpBranchAbort, Payload: (BranchAbortReq{BranchID: 9, FenceEpoch: 3}).Encode()},
				{Opcode: OpPing, Payload: []byte{}},
			},
		}
		got, err := DecodeBatchReq(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}

		// Empty batch round-trip.
		emptyGot, err := DecodeBatchReq((BatchReq{}).Encode())
		if err != nil || len(emptyGot.Items) != 0 {
			t.Fatalf("empty batch: got %+v (%v)", emptyGot, err)
		}
	})

	t.Run("BatchResp", func(t *testing.T) {
		want := BatchResp{
			Status: StatusOk,
			Responses: [][]byte{
				(BranchForkResp{Status: StatusOk, NewBranch: 5, StateHash: 0x1111}).Encode(),
				(StatusHashResp{Status: StatusOk, StateHash: 0x2222, DetailU64: 0}).Encode(),
				{},
			},
		}
		got, err := DecodeBatchResp(want.Encode())
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("got %+v (%v), want %+v", got, err, want)
		}

		// Malformed huge item/response counts must fail without OOM.
		var bomb [6]byte
		binary.LittleEndian.PutUint16(bomb[0:2], StatusOk)
		binary.LittleEndian.PutUint32(bomb[2:6], 0xFFFFFFFF)
		if _, err := DecodeBatchResp(bomb[:]); !errors.Is(err, ErrLengthOverflow) {
			t.Fatalf("BatchResp count bomb: got %v, want ErrLengthOverflow", err)
		}
		if _, err := DecodeBatchReq(bomb[2:6]); !errors.Is(err, ErrLengthOverflow) {
			t.Fatalf("BatchReq count bomb: got %v, want ErrLengthOverflow", err)
		}
	})
}

func TestTruncatedPayloadsRejected(t *testing.T) {
	// Every decoder must cleanly reject an empty slice without panicking.
	decoders := []struct {
		name string
		fn   func([]byte) error
	}{
		{"BranchForkReq", func(b []byte) error { _, err := DecodeBranchForkReq(b); return err }},
		{"BranchForkResp", func(b []byte) error { _, err := DecodeBranchForkResp(b); return err }},
		{"BranchCommitReq", func(b []byte) error { _, err := DecodeBranchCommitReq(b); return err }},
		{"StatusHashResp", func(b []byte) error { _, err := DecodeStatusHashResp(b); return err }},
		{"BranchAbortReq", func(b []byte) error { _, err := DecodeBranchAbortReq(b); return err }},
		{"KvPutReq", func(b []byte) error { _, err := DecodeKvPutReq(b); return err }},
		{"KvGetReq", func(b []byte) error { _, err := DecodeKvGetReq(b); return err }},
		{"KvGetResp", func(b []byte) error { _, err := DecodeKvGetResp(b); return err }},
		{"VfsWriteReq", func(b []byte) error { _, err := DecodeVfsWriteReq(b); return err }},
		{"VfsReadReq", func(b []byte) error { _, err := DecodeVfsReadReq(b); return err }},
		{"VfsReadResp", func(b []byte) error { _, err := DecodeVfsReadResp(b); return err }},
		{"EffectStageReq", func(b []byte) error { _, err := DecodeEffectStageReq(b); return err }},
		{"EffectStageResp", func(b []byte) error { _, err := DecodeEffectStageResp(b); return err }},
		{"EffectOpReq", func(b []byte) error { _, err := DecodeEffectOpReq(b); return err }},
		{"CapDelegateReq", func(b []byte) error { _, err := DecodeCapDelegateReq(b); return err }},
		{"CapDelegateResp", func(b []byte) error { _, err := DecodeCapDelegateResp(b); return err }},
		{"StatsResp", func(b []byte) error { _, err := DecodeStatsResp(b); return err }},
		{"BatchReq", func(b []byte) error { _, err := DecodeBatchReq(b); return err }},
		{"BatchResp", func(b []byte) error { _, err := DecodeBatchResp(b); return err }},
	}

	for _, tc := range decoders {
		if err := tc.fn(nil); err == nil {
			t.Fatalf("%s: expected error on empty payload, got nil", tc.name)
		}
		if err := tc.fn([]byte{0x01}); err == nil {
			t.Fatalf("%s: expected error on 1-byte payload, got nil", tc.name)
		}
	}
}

func TestOpcodeAndStatusNames(t *testing.T) {
	for op := OpPing; op <= OpShutdown; op++ {
		name := OpcodeName(op)
		if name == "" || bytes.HasPrefix([]byte(name), []byte("UNKNOWN_")) {
			t.Fatalf("OpcodeName(%d) = %q, want known name", op, name)
		}
	}
	if got := OpcodeName(999); got != "UNKNOWN_OPCODE(999)" {
		t.Fatalf("OpcodeName(999) = %q", got)
	}

	for st := StatusOk; st <= StatusRevoked; st++ {
		name := StatusName(st)
		if name == "" || bytes.HasPrefix([]byte(name), []byte("UNKNOWN_")) {
			t.Fatalf("StatusName(%d) = %q, want known name", st, name)
		}
	}
	if got := StatusName(999); got != "UNKNOWN_STATUS(999)" {
		t.Fatalf("StatusName(999) = %q", got)
	}
}
