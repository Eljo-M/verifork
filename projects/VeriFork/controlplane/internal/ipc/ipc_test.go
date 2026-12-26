package ipc

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

func startEchoServer(t *testing.T, srv net.Conn) {
	t.Helper()
	go func() {
		defer srv.Close()
		for {
			f, _, err := wire.ReadFrame(srv)
			if err != nil {
				return
			}
			respOp := f.Header.Opcode
			respPayload := f.Payload
			if f.Header.Opcode == wire.OpPing {
				respOp = wire.OpPong
			} else if f.Header.Opcode == wire.OpBatch {
				req, decErr := wire.DecodeBatchReq(f.Payload)
				if decErr == nil {
					resps := make([][]byte, len(req.Items))
					for i, item := range req.Items {
						resps[i] = item.Payload
					}
					respPayload = (wire.BatchResp{Status: wire.StatusOk, Responses: resps}).Encode()
				}
			}
			if _, werr := wire.WriteFrame(srv, respOp, wire.FlagNone, f.Header.RequestID, respPayload); werr != nil {
				return
			}
		}
	}()
}

func TestFrameConnPipelinedConcurrent(t *testing.T) {
	cConn, sConn := net.Pipe()
	startEchoServer(t, sConn)

	tap := NewWireTap(128)
	fc := NewFrameConn(cConn, 32, tap)
	defer fc.Close()

	const workers = 16
	const iters = 25
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(id int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for i := 0; i < iters; i++ {
				if err := fc.Ping(ctx); err != nil {
					t.Errorf("worker %d iter %d ping failed: %v", id, i, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	if tap.Count() != workers*iters*2 {
		t.Fatalf("expected %d tap entries, got %d", workers*iters*2, tap.Count())
	}
	snap := tap.Snapshot(10)
	if len(snap) != 10 {
		t.Fatalf("expected 10 snapshot entries, got %d", len(snap))
	}
	for _, e := range snap {
		if !e.CRCValid {
			t.Fatalf("expected valid CRC in tap entry seq=%d", e.Seq)
		}
	}
}

func TestFrameConnBatchAndEOF(t *testing.T) {
	cConn, sConn := net.Pipe()
	startEchoServer(t, sConn)

	fc := NewFrameConn(cConn, 16, NewWireTap(64))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := fc.CallBatch(ctx, []wire.BatchItem{
		{Opcode: wire.OpPing, Payload: []byte("a")},
		{Opcode: wire.OpPing, Payload: []byte("bb")},
	})
	if err != nil {
		t.Fatalf("CallBatch failed: %v", err)
	}
	if resp.Status != wire.StatusOk || len(resp.Responses) != 2 || string(resp.Responses[1]) != "bb" {
		t.Fatalf("unexpected batch resp: %+v", resp)
	}

	_ = sConn.Close()
	time.Sleep(20 * time.Millisecond)
	if err := fc.Ping(ctx); err == nil {
		t.Fatalf("expected error after remote close")
	}
	_ = fc.Close()
}
