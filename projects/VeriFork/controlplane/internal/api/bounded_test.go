package api

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ipc"
	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

const handlerCeiling = 475 * time.Millisecond

type probeObservation struct {
	body    map[string]any
	code    int
	elapsed time.Duration
	err     error
}

func probeRequest(handler http.Handler, token, path string, ctx context.Context) probeObservation {
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Verifork-Tenant", "studio")
	start := time.Now()
	handler.ServeHTTP(rr, req)
	result := probeObservation{code: rr.Code, elapsed: time.Since(start)}
	result.err = json.Unmarshal(rr.Body.Bytes(), &result.body)
	return result
}

func denyProbe(t *testing.T, result probeObservation) {
	t.Helper()
	if result.code != 503 || result.err != nil || result.elapsed > handlerCeiling ||
		result.body["ready"] != false || result.body["supervised_steps"] != false ||
		result.body["worker_alive"] != false || result.body["readiness_budget_ms"] != float64(350) {
		t.Fatalf("late or positive probe %+v", result)
	}
	for _, key := range []string{"tick", "wal_lsn", "committed_branches"} {
		if _, exists := result.body[key]; exists {
			t.Fatalf("stale field %q in busy response", key)
		}
	}
}

func waitBounded(t *testing.T, condition func() bool) {
	t.Helper()
	end := time.Now().Add(3 * time.Second)
	for !condition() {
		if time.Now().After(end) {
			t.Fatal("condition did not settle")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func waitProbe(t *testing.T, ch <-chan probeObservation) probeObservation {
	t.Helper()
	select {
	case sample := <-ch:
		return sample
	case <-time.After(2 * time.Second):
		t.Fatal("probe stuck")
	}
	return probeObservation{}
}

func quietLock(s *Server) bool {
	if !s.mu.TryLock() {
		return false
	}
	s.mu.Unlock()
	return true
}

func TestBoundedContentionAndAccounting(t *testing.T) {
	r := openRehearsal(t)
	if _, err := r.client.Step(context.Background(), "prior"); err != nil {
		t.Fatal(err)
	}
	if err := r.worker.KillHard(); err != nil {
		t.Fatal(err)
	}
	waitBounded(t, func() bool {
		c := r.guard.stats.latest.Load()
		return c != nil && c.verified == 1
	})
	h := r.Handler()
	base := runtime.NumGoroutine()
	const count = 512
	paths := []string{"/readyz", "/healthz", "/api/v1/health"}
	out := make(chan probeObservation, count)
	var peak time.Duration
	func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		start := make(chan struct{})
		for n := 0; n < count; n++ {
			go func(path string) { <-start; out <- probeRequest(h, r.token, path, context.Background()) }(paths[n%3])
		}
		close(start)
		for i := 0; i < count; i++ {
			got := waitProbe(t, out)
			denyProbe(t, got)
			if got.body["reason"] != errReadinessBusy.Error() || got.body["worker_status_known"] != false ||
				got.body["worker_process_alive"] != nil || got.body["worker_pid"] != float64(0) {
				t.Fatal(got.body)
			}
			for _, key := range []string{"restart_attempts", "worker_restarts", "verified_recoveries"} {
				if got.body[key] != float64(1) {
					t.Fatalf("lost %s", key)
				}
			}
			if got.elapsed > peak {
				peak = got.elapsed
			}
		}
		waitBounded(t, func() bool { return runtime.NumGoroutine() <= base+3 })
		if r.guard.stats.busy.Load() != count {
			t.Fatal("busy counter")
		}
		live := probeRequest(h, r.token, "/livez", context.Background())
		if live.code != 200 || live.body["alive"] != true {
			t.Fatal("not live")
		}
	}()
	healthy := probeRequest(h, r.token, "/readyz", context.Background())
	if healthy.code != 200 || healthy.body["tick"] != float64(1) {
		t.Fatal(healthy)
	}
	t.Logf("contention probes=%d peak_us=%d attempts=1 starts=1 verified=1", count, peak.Microseconds())
}

// The same lock transfer used by the actual disk scan is exercised with a
// deliberately stalled synchronous read. The test owns the release barrier.
func TestBoundedBlockedInspection(t *testing.T) {
	r := openRehearsal(t)
	h := r.Handler()
	before := runtime.NumGoroutine()
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	ctx, cancel := context.WithTimeout(context.Background(), operatorProbeBudget)
	defer cancel()
	response := make(chan error, 1)
	start := time.Now()
	go func() {
		err := r.acquireProbe(ctx, func() { close(started); <-release; r.checkSupervisedReadLocked() })
		if err == nil {
			r.mu.Unlock()
		}
		response <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("scan did not start")
	}
	select {
	case err := <-response:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("abandoned scan blocked caller")
	}
	elapsed := time.Since(start)
	if elapsed < 300*time.Millisecond || elapsed > handlerCeiling {
		t.Fatal(elapsed)
	}
	for i := 0; i < 256; i++ {
		denyProbe(t, probeRequest(h, r.token, "/readyz", context.Background()))
	}
	if runtime.NumGoroutine() > before+3 {
		t.Fatal("inspectors accumulated")
	}
	if quietLock(r.Server) {
		t.Fatal("abandoned disk read lost exclusive guard")
	}
	unblock()
	waitBounded(t, func() bool { return quietLock(r.Server) })
	ok := probeRequest(h, r.token, "/readyz", context.Background())
	if ok.code != 200 || ok.body["worker_probe_timeouts_total"] != float64(0) {
		t.Fatal(ok)
	}
	t.Logf("stalled inspection elapsed_us=%d rejected=256 released=true", elapsed.Microseconds())
}

func TestBoundedCanceledLockHandoff(t *testing.T) {
	r := openRehearsal(t)
	before := runtime.NumGoroutine()
	for n := 0; n < 256; n++ {
		ctx, cancel := context.WithCancel(context.Background())
		called := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			err := r.acquireProbe(ctx, func() { close(called); <-ctx.Done() })
			if err == nil {
				r.mu.Unlock()
			}
			result <- err
		}()
		select {
		case <-called:
			cancel()
		case <-time.After(time.Second):
			cancel()
			t.Fatal("cancellation setup")
		}
		select {
		case err := <-result:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("canceled inspection lost waiter")
		}
		waitBounded(t, func() bool { return quietLock(r.Server) })
	}
	waitBounded(t, func() bool { return runtime.NumGoroutine() <= before+3 })
	if probeRequest(r.Handler(), r.token, "/readyz", context.Background()).code != 200 {
		t.Fatal("lost mutex after cancellation")
	}
}

func TestBoundedCanceledAtEntry(t *testing.T) {
	r := openRehearsal(t)
	h := r.Handler()
	count := r.tap.Count()
	for _, path := range []string{"/readyz", "/healthz", "/api/v1/health"} {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := probeRequest(h, r.token, path, ctx)
		denyProbe(t, got)
		if got.body["reason"] != context.Canceled.Error() {
			t.Fatal(got.body)
		}
		expired, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		got = probeRequest(h, r.token, path, expired)
		stop()
		denyProbe(t, got)
		if got.body["reason"] != context.DeadlineExceeded.Error() {
			t.Fatal(got.body)
		}
	}
	if r.tap.Count() != count || r.guard.stats.canceled.Load() != 3 || r.guard.stats.expired.Load() != 3 {
		t.Fatal("expired call started work or was miscounted")
	}
}

// The ordinary worker tests exercise SIGSTOP and real AF_UNIX traffic. A
// controlled pipe adds a deterministic blocked *write* and lets us order two
// replies on the same FrameConn without changing the worker binary or wire code.
type deadlineWitness struct {
	net.Conn
	once    sync.Once
	entered chan struct{}
	changes atomic.Uint64
	writes  atomic.Uint64
}

func (c *deadlineWitness) Write(p []byte) (int, error) {
	c.writes.Add(1)
	c.once.Do(func() { close(c.entered) })
	return c.Conn.Write(p)
}
func (c *deadlineWitness) SetDeadline(d time.Time) error {
	c.changes.Add(1)
	return c.Conn.SetDeadline(d)
}
func (c *deadlineWitness) SetReadDeadline(d time.Time) error {
	c.changes.Add(1)
	return c.Conn.SetReadDeadline(d)
}
func (c *deadlineWitness) SetWriteDeadline(d time.Time) error {
	c.changes.Add(1)
	return c.Conn.SetWriteDeadline(d)
}

type controlledFrame struct {
	client *deadlineWitness
	peer   net.Conn
	frame  *ipc.FrameConn
}

func controlledProbe(t *testing.T, r *rehearsal) *controlledFrame {
	t.Helper()
	c, peer := net.Pipe()
	if err := peer.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		t.Fatal(err)
	}
	client := &deadlineWitness{Conn: c, entered: make(chan struct{})}
	replacement := ipc.NewFrameConn(client, 128, nil)
	r.mu.Lock()
	previous := r.conn
	r.conn = replacement
	r.mu.Unlock()
	t.Cleanup(func() {
		_ = peer.Close()
		_ = replacement.Close()
		r.mu.Lock()
		if !r.closed {
			r.conn = previous
		}
		r.mu.Unlock()
		if client.changes.Load() != 0 {
			t.Error("readiness changed shared connection deadlines")
		}
	})
	return &controlledFrame{client, peer, replacement}
}

func (p *controlledFrame) nextPing(t *testing.T) uint64 {
	t.Helper()
	msg, _, err := wire.ReadFrame(p.peer)
	if err != nil || msg.Header.Opcode != wire.OpPing {
		t.Fatalf("missing ping %v", err)
	}
	return msg.Header.RequestID
}

func (p *controlledFrame) pong(t *testing.T, id uint64) {
	t.Helper()
	data, err := wire.EncodeFrame(wire.OpPong, wire.FlagNone, id, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := p.peer.Write(data); err != nil || n != len(data) {
		t.Fatalf("pong failed %d %v", n, err)
	}
}

func TestBoundedWriteAndSharedBudget(t *testing.T) {
	r := openRehearsal(t)
	gate := controlledProbe(t, r)
	actual := r.Handler()
	// Model pre-routing latency already spent inside the request budget.
	handler := withReadinessBudget(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		time.Sleep(230 * time.Millisecond)
		actual.ServeHTTP(w, req)
	}))
	begin := runtime.NumGoroutine()
	sample := probeRequest(handler, r.token, "/readyz", context.Background())
	denyProbe(t, sample)
	if sample.elapsed < 300*time.Millisecond || sample.body["reason"] != errWorkerStalled.Error() ||
		sample.body["worker_probe_timeouts_total"] != float64(1) || sample.body["readiness_deadlines_total"] != float64(1) {
		t.Fatal(sample)
	}
	select {
	case <-gate.client.entered:
	default:
		t.Fatal("probe did not reach blocked write")
	}
	for i := 0; i < 128; i++ {
		again := probeRequest(actual, r.token, "/readyz", context.Background())
		denyProbe(t, again)
		if again.body["worker_probe_timeouts_total"] != float64(1) || again.body["restart_attempts"] != float64(0) {
			t.Fatal(again)
		}
	}
	if gate.client.writes.Load() != 1 || runtime.NumGoroutine() > begin+4 {
		t.Fatal("outstanding probe fanout")
	}
	r.mu.Lock()
	orphan := r.guard.probe
	r.mu.Unlock()
	if orphan == nil {
		t.Fatal("lost pending probe")
	}
	_ = gate.peer.Close()
	select {
	case err := <-orphan.done:
		if err == nil {
			t.Fatal("closed connection produced acknowledgement")
		}
	case <-time.After(time.Second):
		t.Fatal("write survived connection close")
	}
	t.Logf("pre-routing_ms=230 total_us=%d blocked_checks=128 outstanding_writes=1", sample.elapsed.Microseconds())
}

func TestBoundedCancellationAndLateReply(t *testing.T) {
	r := openRehearsal(t)
	gate := controlledProbe(t, r)
	h := r.Handler()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan probeObservation, 1)
	go func() { out <- probeRequest(h, r.token, "/readyz", ctx) }()
	old := gate.nextPing(t)
	otherCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	other := make(chan error, 1)
	go func() { other <- gate.frame.Ping(otherCtx) }()
	unrelated := gate.nextPing(t)
	if unrelated == old {
		t.Fatal("duplicate IPC identifier")
	}
	canceledAt := time.Now()
	cancel()
	canceled := waitProbe(t, out)
	denyProbe(t, canceled)
	if canceled.body["reason"] != context.Canceled.Error() || canceled.body["worker_probe_timeouts_total"] != float64(0) ||
		canceled.body["readiness_cancellations_total"] != float64(1) || time.Since(canceledAt) > 200*time.Millisecond {
		t.Fatal(canceled)
	}
	gate.pong(t, unrelated)
	if err := <-other; err != nil {
		t.Fatalf("another call affected %v", err)
	}
	r.mu.Lock()
	ignored := r.guard.probe
	r.mu.Unlock()
	if ignored == nil {
		t.Fatal("lost abandoned ping")
	}
	gate.pong(t, old)
	waitBounded(t, func() bool { return len(ignored.done) == 1 })
	go func() { out <- probeRequest(h, r.token, "/readyz", context.Background()) }()
	fresh := gate.nextPing(t)
	if fresh == old || fresh == unrelated {
		t.Fatal("stale identifier")
	}
	select {
	case <-out:
		t.Fatal("stale pong authorized readiness")
	default:
	}
	gate.pong(t, fresh)
	current := waitProbe(t, out)
	if current.code != 200 || current.body["ready"] != true || gate.client.writes.Load() != 3 ||
		current.body["restart_attempts"] != float64(0) {
		t.Fatal(current)
	}
}

func TestBoundedShorterCallerDeadline(t *testing.T) {
	r := openRehearsal(t)
	gate := controlledProbe(t, r)
	ctx, cancel := context.WithTimeout(context.Background(), 95*time.Millisecond)
	defer cancel()
	sample := probeRequest(r.Handler(), r.token, "/api/v1/health", ctx)
	denyProbe(t, sample)
	if sample.elapsed > 260*time.Millisecond || sample.elapsed < 50*time.Millisecond ||
		sample.body["restart_attempts"] != float64(0) || gate.client.writes.Load() != 1 {
		t.Fatal(sample)
	}
	t.Logf("caller_budget_ms=95 elapsed_us=%d", sample.elapsed.Microseconds())
}

func TestBoundedProbeCannotAuthorizeUnverifiedHistory(t *testing.T) {
	r := openRehearsal(t)
	h := r.Handler()
	r.Close()
	for _, path := range []string{"/readyz", "/api/v1/health", "/healthz"} {
		denyProbe(t, probeRequest(h, r.token, path, context.Background()))
	}
	if live := probeRequest(h, r.token, "/livez", context.Background()); live.code != 503 || live.body["alive"] != false {
		t.Fatal(live)
	}
}
