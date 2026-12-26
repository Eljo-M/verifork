package ipc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

var (
	ErrConnClosed = errors.New("ipc: connection closed")
)

type callResult struct {
	frame *wire.Frame
	err   error
}

// FrameConn multiplexes pipelined binary IPC requests over an io.ReadWriteCloser
// with credit-based backpressure and optional raw wire-tap recording.
type FrameConn struct {
	rwc     io.ReadWriteCloser
	tap     *WireTap
	credits chan struct{}

	writeMu sync.Mutex
	bw      *bufio.Writer

	mu       sync.Mutex
	pending  map[uint64]chan callResult
	closed   bool
	closeErr error

	nextReqID uint64
	done      chan struct{}
}

func NewFrameConn(rwc io.ReadWriteCloser, maxInFlight int, tap *WireTap) *FrameConn {
	if maxInFlight <= 0 {
		maxInFlight = 1024
	}
	fc := &FrameConn{
		rwc:     rwc,
		tap:     tap,
		credits: make(chan struct{}, maxInFlight),
		bw:      bufio.NewWriterSize(rwc, 64*1024),
		pending: make(map[uint64]chan callResult),
		done:    make(chan struct{}),
	}
	go fc.readLoop()
	return fc
}

func (fc *FrameConn) readLoop() {
	br := bufio.NewReaderSize(fc.rwc, 64*1024)
	defer close(fc.done)
	for {
		frame, raw, err := wire.ReadFrame(br)
		if len(raw) > 0 && fc.tap != nil {
			fc.tap.Record("RX", raw)
		}
		if err != nil {
			fc.failAll(err)
			return
		}
		fc.mu.Lock()
		ch, ok := fc.pending[frame.Header.RequestID]
		if ok {
			delete(fc.pending, frame.Header.RequestID)
		}
		fc.mu.Unlock()
		if ok {
			ch <- callResult{frame: frame}
		}
	}
}

func (fc *FrameConn) failAll(err error) {
	if err == nil {
		err = ErrConnClosed
	}
	fc.mu.Lock()
	if !fc.closed {
		fc.closed = true
		fc.closeErr = err
		for id, ch := range fc.pending {
			ch <- callResult{err: err}
			delete(fc.pending, id)
		}
	}
	fc.mu.Unlock()
}

func (fc *FrameConn) Close() error {
	fc.failAll(ErrConnClosed)
	err := fc.rwc.Close()
	<-fc.done
	return err
}

func (fc *FrameConn) Call(ctx context.Context, opcode uint16, flags uint16, payload []byte) (*wire.Frame, error) {
	select {
	case fc.credits <- struct{}{}:
		defer func() { <-fc.credits }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	reqID := atomic.AddUint64(&fc.nextReqID, 1)
	raw, err := wire.EncodeFrame(opcode, flags, reqID, payload)
	if err != nil {
		return nil, err
	}

	ch := make(chan callResult, 1)
	fc.mu.Lock()
	if fc.closed {
		err := fc.closeErr
		fc.mu.Unlock()
		return nil, err
	}
	fc.pending[reqID] = ch
	fc.mu.Unlock()

	fc.writeMu.Lock()
	_, werr := fc.bw.Write(raw)
	if werr == nil {
		werr = fc.bw.Flush()
	}
	fc.writeMu.Unlock()

	if werr != nil {
		fc.mu.Lock()
		delete(fc.pending, reqID)
		fc.mu.Unlock()
		fc.failAll(werr)
		return nil, werr
	}
	if fc.tap != nil {
		fc.tap.Record("TX", raw)
	}

	select {
	case res := <-ch:
		return res.frame, res.err
	case <-ctx.Done():
		fc.mu.Lock()
		delete(fc.pending, reqID)
		fc.mu.Unlock()
		return nil, ctx.Err()
	}
}

func (fc *FrameConn) Ping(ctx context.Context) error {
	resp, err := fc.Call(ctx, wire.OpPing, wire.FlagNone, nil)
	if err != nil {
		return err
	}
	if resp.Header.Opcode != wire.OpPong {
		return fmt.Errorf("ipc: unexpected ping opcode %d", resp.Header.Opcode)
	}
	return nil
}

func (fc *FrameConn) ForkBranch(ctx context.Context, req wire.BranchForkReq) (wire.BranchForkResp, error) {
	f, err := fc.Call(ctx, wire.OpBranchFork, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.BranchForkResp{}, err
	}
	return wire.DecodeBranchForkResp(f.Payload)
}

func (fc *FrameConn) CommitBranch(ctx context.Context, req wire.BranchCommitReq) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, wire.OpBranchCommit, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) AbortBranch(ctx context.Context, req wire.BranchAbortReq) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, wire.OpBranchAbort, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) KvPut(ctx context.Context, req wire.KvPutReq) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, wire.OpKvPut, wire.FlagNone, req.Encode())
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) KvGet(ctx context.Context, req wire.KvGetReq) (wire.KvGetResp, error) {
	f, err := fc.Call(ctx, wire.OpKvGet, wire.FlagNone, req.Encode())
	if err != nil {
		return wire.KvGetResp{}, err
	}
	return wire.DecodeKvGetResp(f.Payload)
}

func (fc *FrameConn) VfsWrite(ctx context.Context, req wire.VfsWriteReq) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, wire.OpVfsWrite, wire.FlagNone, req.Encode())
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) VfsRead(ctx context.Context, req wire.VfsReadReq) (wire.VfsReadResp, error) {
	f, err := fc.Call(ctx, wire.OpVfsRead, wire.FlagNone, req.Encode())
	if err != nil {
		return wire.VfsReadResp{}, err
	}
	return wire.DecodeVfsReadResp(f.Payload)
}

func (fc *FrameConn) StageEffect(ctx context.Context, req wire.EffectStageReq) (wire.EffectStageResp, error) {
	f, err := fc.Call(ctx, wire.OpEffectStage, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.EffectStageResp{}, err
	}
	return wire.DecodeEffectStageResp(f.Payload)
}

func (fc *FrameConn) EffectOp(ctx context.Context, opcode uint16, req wire.EffectOpReq) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, opcode, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) DelegateCap(ctx context.Context, req wire.CapDelegateReq) (wire.CapDelegateResp, error) {
	f, err := fc.Call(ctx, wire.OpCapDelegate, wire.FlagFenced, req.Encode())
	if err != nil {
		return wire.CapDelegateResp{}, err
	}
	return wire.DecodeCapDelegateResp(f.Payload)
}

func (fc *FrameConn) Stats(ctx context.Context) (wire.StatsResp, error) {
	f, err := fc.Call(ctx, wire.OpStatsQuery, wire.FlagNone, nil)
	if err != nil {
		return wire.StatsResp{}, err
	}
	return wire.DecodeStatsResp(f.Payload)
}

func (fc *FrameConn) WalFlush(ctx context.Context) (wire.StatusHashResp, error) {
	f, err := fc.Call(ctx, wire.OpWalFlush, wire.FlagNone, nil)
	if err != nil {
		return wire.StatusHashResp{}, err
	}
	return wire.DecodeStatusHashResp(f.Payload)
}

func (fc *FrameConn) CallBatch(ctx context.Context, items []wire.BatchItem) (wire.BatchResp, error) {
	req := wire.BatchReq{Items: items}
	f, err := fc.Call(ctx, wire.OpBatch, wire.FlagIsBatch, req.Encode())
	if err != nil {
		return wire.BatchResp{}, err
	}
	return wire.DecodeBatchResp(f.Payload)
}

func (fc *FrameConn) Shutdown(ctx context.Context) error {
	_, err := fc.Call(ctx, wire.OpShutdown, wire.FlagNone, nil)
	return err
}
