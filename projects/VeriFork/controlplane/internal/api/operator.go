package api

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ipc"
)

const operatorProbeBudget = 350 * time.Millisecond

var errWorkerStalled = errors.New("worker probe timeout")
var errWorkerUnavailable = errors.New("worker unavailable")
var errReadinessBusy = errors.New("readiness busy")

// One immutable snapshot per counter change. Busy requests must never call
// back into the worker or wait on s.mu, even to report restart accounting.
type operatorCounters struct {
	epoch, restarts, verified, timeouts uint64
	attempts                            int
}

type operatorStats struct {
	latest                  atomic.Pointer[operatorCounters]
	busy, expired, canceled atomic.Uint64
}

// Called under s.mu or during initialization before the server escapes.
func (s *Server) publishCountersLocked() {
	g := s.guard
	g.stats.latest.Store(&operatorCounters{
		epoch: s.epoch, restarts: g.workerStarts, verified: s.crashesHealed,
		timeouts: g.probeTimeouts, attempts: g.attempts,
	})
}

// Start the same absolute budget before authentication and routing. Do not
// attach it to state, event streams or writes. Caller cancellation of a probe
// must never become a decision about the disposition of a named step.
func withReadinessBudget(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/readyz", "/healthz", "/api/v1/health":
			ctx, cancel := context.WithTimeout(r.Context(), operatorProbeBudget)
			defer cancel()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

// If the runtime has not yet delivered the timer callback, the monotonic
// clock still prevents a late reply from becoming a positive response.
func probeExpired(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// No goroutine queues behind a mutation, a restart or another inspection.
// Admitting at most one scan bounds background work if an OS file read stalls.
// A canceled scan still owns the lock until its synchronous inspection returns.
// The unbuffered send transfers unlock responsibility only to a live caller.
func (s *Server) acquireProbe(ctx context.Context, inspectLocked func()) error {
	if err := probeExpired(ctx); err != nil {
		return err
	}
	if !s.mu.TryLock() {
		return errReadinessBusy
	}
	handoff := make(chan struct{})
	go func() {
		if probeExpired(ctx) == nil {
			inspectLocked()
		}
		select {
		case handoff <- struct{}{}:
		case <-ctx.Done():
			s.mu.Unlock()
		}
	}()
	select {
	case <-handoff:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

type workerProbe struct {
	conn *ipc.FrameConn
	done chan error
}

// At most one read-only ping per connection may outlive its waiter. Timeouts
// never touch the shared file descriptor or cancel an in-flight write. Closing
// the worker connection releases the outstanding call. A later check needs a
// fresh acknowledgement even if a previously abandoned ping just succeeded.
func (s *Server) pingLocked(ctx context.Context) error {
	g := s.guard
	if err := probeExpired(ctx); err != nil {
		return err
	}
	if prior := g.probe; prior != nil {
		if prior.conn == s.conn {
			select {
			case err := <-prior.done:
				if err != nil {
					g.probe = nil
					return errWorkerUnavailable
				}
			default:
				return errWorkerStalled
			}
		}
		g.probe = nil
	}
	flight := &workerProbe{conn: s.conn, done: make(chan error, 1)}
	go func() { flight.done <- flight.conn.Ping(context.Background()) }()
	var pingErr error
	select {
	case pingErr = <-flight.done:
	case <-ctx.Done():
		g.probe = flight
	}
	if err := probeExpired(ctx); err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		g.probeTimeouts++
		s.publishCountersLocked()
		return errWorkerStalled
	}
	if pingErr != nil {
		return errWorkerUnavailable
	}
	return nil
}

// Existing checks inside a state read or a mutation use their own ping
// budget. The caller already holds s.mu and retains responsibility for any
// pending durable intent.
func (s *Server) operatorReadyLocked() error {
	if s.closed {
		return errWorkerUnavailable
	}
	s.checkSupervisedReadLocked()
	if s.guard.failure != nil {
		return s.guard.failure
	}
	if !s.liveVerified || s.worker == nil || s.conn == nil || !s.worker.Alive() {
		return errWorkerUnavailable
	}
	ctx, cancel := context.WithTimeout(context.Background(), operatorProbeBudget)
	defer cancel()
	err := s.pingLocked(ctx)
	// An elapsed read budget alone is never evidence of a child exit.
	if errors.Is(err, context.DeadlineExceeded) {
		return errWorkerStalled
	}
	if err != nil {
		return err
	}
	if !s.worker.Alive() {
		return errWorkerUnavailable
	}
	return nil
}

// This path is independent of both process and server locks. Never recycle a
// positive snapshot, a PID or workflow fields when the current state is unknown.
func (s *Server) negativeHealth(err error) (map[string]interface{}, int) {
	return s.healthReport(err, false, false, 0)
}

func (s *Server) healthReport(err error, known, running bool, pid int) (map[string]interface{}, int) {
	stats := &s.guard.stats
	switch {
	case errors.Is(err, errReadinessBusy):
		stats.busy.Add(1)
	case errors.Is(err, context.DeadlineExceeded):
		stats.expired.Add(1)
	case errors.Is(err, context.Canceled):
		stats.canceled.Add(1)
	}
	totals := stats.latest.Load()
	if totals == nil {
		totals = &operatorCounters{}
	}
	ready := known && running && err == nil
	status, code := "ok", http.StatusOK
	if !ready {
		status, code = "unavailable", http.StatusServiceUnavailable
	}
	var processAlive interface{}
	if known {
		processAlive = running
	}
	result := map[string]interface{}{
		"status": status, "ready": ready, "mode": "live_cpp20_ipc", "epoch": totals.epoch,
		"worker_alive": ready, "worker_process_alive": processAlive, "worker_responsive": ready,
		"worker_pid": pid, "worker_status_known": known, "durable_steps": false, "supervised_steps": ready,
		"restart_attempts": totals.attempts, "restart_limit": s.cfg.Supervision.MaxRestarts,
		"worker_restarts": totals.restarts, "verified_recoveries": totals.verified,
		"worker_probe_timeouts_total": totals.timeouts, "worker_probe_timeout_ms": operatorProbeBudget.Milliseconds(),
		"readiness_budget_ms": operatorProbeBudget.Milliseconds(), "readiness_busy_total": stats.busy.Load(),
		"readiness_deadlines_total": stats.expired.Load(), "readiness_cancellations_total": stats.canceled.Load(),
	}
	if ready {
		// Only the lock-owning success path may inspect workflow counters.
		result["tick"] = s.tick
		result["wal_lsn"] = s.walLsn
		result["committed_branches"] = s.committedBranches
	} else if err != nil {
		result["reason"] = err.Error()
	} else {
		result["reason"] = errWorkerUnavailable.Error()
	}
	return result, code
}

func (s *Server) operatorHealth(parent context.Context) (map[string]interface{}, int) {
	// Also bound direct invocations. WithTimeout retains an earlier deadline
	// installed at HTTP entry, including any shorter deadline from the caller.
	ctx, cancel := context.WithTimeout(parent, operatorProbeBudget)
	defer cancel()
	if err := s.acquireProbe(ctx, s.checkSupervisedReadLocked); err != nil {
		return s.negativeHealth(err)
	}
	defer s.mu.Unlock()
	if err := probeExpired(ctx); err != nil {
		return s.negativeHealth(err)
	}
	if s.closed || s.worker == nil {
		return s.negativeHealth(errWorkerUnavailable)
	}
	alive, pid, known := s.worker.TryStatus()
	if !known {
		return s.negativeHealth(errReadinessBusy)
	}
	err := s.guard.failure
	if err == nil {
		if !alive || !s.liveVerified || s.conn == nil {
			err = errWorkerUnavailable
		} else {
			err = s.pingLocked(ctx)
			if errors.Is(err, errWorkerStalled) && errors.Is(probeExpired(ctx), context.DeadlineExceeded) {
				s.guard.stats.expired.Add(1)
			}
			alive, pid, known = s.worker.TryStatus()
			if !known {
				return s.negativeHealth(errReadinessBusy)
			}
		}
	}
	if err == nil {
		if expired := probeExpired(ctx); expired != nil {
			return s.negativeHealth(expired)
		}
	}
	return s.healthReport(err, known, alive, pid)
}

func (s *Server) handleProcessLive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	select {
	case <-s.guard.stop:
		writeJSON(w, http.StatusServiceUnavailable, map[string]bool{"alive": false})
	default:
		writeJSON(w, http.StatusOK, map[string]bool{"alive": true})
	}
}
