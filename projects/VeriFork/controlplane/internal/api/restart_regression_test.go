// The exact same tests run against the handoff API and this patch.
// Both use the same local, instrumented, out-of-process C++ worker.
package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ctl"
	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

func liveConfig(t *testing.T) ServerConfig {
	t.Helper()
	worker := os.Getenv("VERIFORK_WORKER_BIN")
	if worker == "" {
		t.Fatal("VERIFORK_WORKER_BIN must name the compiled local worker")
	}
	return ServerConfig{WorkerBin: worker, DataDir: t.TempDir(), Seed: 28103}
}

type fixture struct {
	*Server
	ts     *httptest.Server
	client *ctl.Client
}

func (f *fixture) stop() {
	f.ts.Close()
	f.Server.Close()
}
func live(t *testing.T, cfg ServerConfig) *fixture {
	t.Helper()
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server.Handler())
	c, err := ctl.NewClient(ts.URL, ctl.WithHTTPClient(ts.Client()))
	if err != nil {
		ts.Close()
		server.Close()
		t.Fatal(err)
	}
	f := &fixture{server, ts, c}
	t.Cleanup(f.stop)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, err := c.Health(ctx)
	if err != nil || h.Mode != "live_cpp20_ipc" || !h.WorkerAlive || h.WorkerPID <= 0 {
		t.Fatalf("live worker missing: %+v %v", h, err)
	}
	return f
}

func ordinaryStep(t *testing.T, f *fixture) *ctl.StateSnapshot {
	t.Helper()
	snap, err := f.client.Step(context.Background())
	if err != nil {
		t.Fatalf("ordinary step failed: %v", err)
	}
	return snap
}

func TestRegressionColdRestartContinuesHistory(t *testing.T) {
	cfg := liveConfig(t)
	first := live(t, cfg)
	before := ordinaryStep(t, first)
	first.stop()
	second := live(t, cfg)
	after, err := second.client.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next, err := second.client.Step(context.Background())
	if err != nil || after.Tick != before.Tick || after.StateHash != before.StateHash || next.Tick != before.Tick+1 {
		t.Fatalf("restart lost progress: tick=%d reopened=%d continuation=%v", before.Tick, after.Tick, err)
	}
}

func TestRegressionLiveCountersMatchWorker(t *testing.T) {
	f := live(t, liveConfig(t))
	s := ordinaryStep(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stats, err := f.conn.Stats(ctx)
	if err != nil || stats.Status != wire.StatusOk {
		t.Fatalf("worker stats unavailable: %+v %v", stats, err)
	}
	if stats.WalLSN != s.WalLsn || stats.AbortedBranches != s.AbortedBranches ||
		stats.CommittedBranches != s.CommittedBranches || fmt.Sprintf("0x%016x", stats.StateHash) != s.StateHash {
		t.Fatalf("HTTP differs from worker: reported LSN=%d aborted=%d, actual LSN=%d aborted=%d",
			s.WalLsn, s.AbortedBranches, stats.WalLSN, stats.AbortedBranches)
	}
}

func TestRegressionLiveRestartLeavesTickAndHashStable(t *testing.T) {
	f := live(t, liveConfig(t))
	a := ordinaryStep(t, f)
	b, err := f.client.InjectFault(context.Background(), "sigkill")
	if err != nil {
		t.Fatal(err)
	}
	if b.WorkerPID == a.WorkerPID || b.WorkerRestarts != a.WorkerRestarts+1 || b.Tick != a.Tick ||
		a.StateHash != b.StateHash || b.WalLsn != a.WalLsn || a.CommittedBranches != b.CommittedBranches {
		t.Fatalf("restart changed committed state: tick %d->%d hash %s->%s", a.Tick, b.Tick, a.StateHash, b.StateHash)
	}
}

func TestRegressionLiveResetPreservesHistory(t *testing.T) {
	f := live(t, liveConfig(t))
	a := ordinaryStep(t, f)
	_, err := f.client.Reset(context.Background(), 19)
	if !ctl.IsStatus(err, http.StatusConflict) {
		t.Fatalf("live reset accepted or wrong status: %v", err)
	}
	b, err := f.client.State(context.Background())
	if err != nil || b.Tick != a.Tick || b.StateHash != a.StateHash || b.Seed != a.Seed {
		t.Fatalf("history changed on reset: %v", err)
	}
}

func TestRegressionNamedRetryCommitsOnlyOnce(t *testing.T) {
	f := live(t, liveConfig(t))
	for i := 0; i < 2; i++ {
		resp, err := f.ts.Client().Post(f.ts.URL+"/api/v1/control", "application/json",
			strings.NewReader(`{"action":"step","request_id":"invoice-042"}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d", resp.StatusCode)
		}
	}
	s, err := f.client.State(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Tick != 1 || s.CommittedBranches != 1 {
		t.Fatalf("two identical named requests committed %d branches at tick %d", s.CommittedBranches, s.Tick)
	}
}

// TestWriteUserHistory is run separately on the original v2 Go API as a
// producer. The patched reader receives private copies of those exact bytes.
const noteKey = "users/fixture/history/revision-7"
const noteValue = "Keep chapter 3 and the alternate ending."
const draftPath = "/drafts/fixture.txt"
const draftValue = "Revision 7\nPreserve these lines.\n"

func TestWriteUserHistory(t *testing.T) {
	cfg := liveConfig(t)
	if path := os.Getenv("VERIFORK_LEGACY_OUTPUT"); path != "" {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		cfg.DataDir = path
	}
	f := live(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	note, err := f.conn.KvPut(ctx, wire.KvPutReq{BranchID: 1, CapID: 1, FenceEpoch: 1, Key: noteKey, Value: noteValue})
	if err != nil || note.Status != wire.StatusOk {
		t.Fatalf("save note: %v %v", note, err)
	}
	draft, err := f.conn.VfsWrite(ctx, wire.VfsWriteReq{BranchID: 1, CapID: 1, FenceEpoch: 1, Path: draftPath, Content: draftValue})
	if err != nil || draft.Status != wire.StatusOk {
		t.Fatalf("save draft: %v %v", draft, err)
	}
	ordinaryStep(t, f)
	if ordinaryStep(t, f).Tick != 2 {
		t.Fatal("legacy workflow did not advance")
	}
	assertHistory(t, f, 2)
	f.stop()
}

func assertHistory(t *testing.T, f *fixture, through int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	read := func(key, want string) {
		v, err := f.conn.KvGet(ctx, wire.KvGetReq{BranchID: 1, CapID: 1, FenceEpoch: 1, Key: key})
		if err != nil || v.Status != wire.StatusOk || !v.Found || v.Value != want || v.Taint != 0 {
			t.Fatalf("saved value mismatch %q: %+v %v", key, v, err)
		}
	}
	read(noteKey, noteValue)
	for i := 1; i <= through; i++ {
		read(fmt.Sprintf("wf/tick/%d", i), fmt.Sprintf("committed-v%d", i))
	}
	draft, err := f.conn.VfsRead(ctx, wire.VfsReadReq{BranchID: 1, CapID: 1, FenceEpoch: 1, Path: draftPath})
	if err != nil || draft.Status != wire.StatusOk || draft.Content != draftValue || draft.Taint != 0 {
		t.Fatalf("saved draft mismatch: %+v %v", draft, err)
	}
}
