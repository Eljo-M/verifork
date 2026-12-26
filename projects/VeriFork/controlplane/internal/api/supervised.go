package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ipc"
	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

// Only a root receipt constitutes a successful response. Mutable process
// details, wire timestamps and the replay flag belong to other endpoints.
type SupervisedReceipt struct {
	Tenant  string      `json:"tenant"`
	Receipt StepReceipt `json:"receipt"`
}

func (s *Server) authenticate(next http.Handler) http.Handler {
	cfg := s.cfg.Supervision
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tenants, auth := r.Header.Values("X-Verifork-Tenant"), r.Header.Values("Authorization")
		if len(tenants) != 1 || tenants[0] != cfg.Tenant || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") ||
			len(auth[0]) < 39 || len(auth[0]) > 263 || strings.ContainsAny(auth[0][7:], " \t\r\n") ||
			subtle.ConstantTimeCompare([]byte(digestOf([]byte(auth[0][7:]))), []byte(cfg.TokenSHA256)) != 1 {
			http.Error(w, "invalid local principal", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) unavailableLocked(reason error) error {
	g := s.guard
	if g.failure == nil {
		g.failure = reason
	}
	s.liveVerified = false
	if s.worker != nil {
		_ = s.worker.KillHard()
	}
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
	}
	return g.failure
}

// Reconcile the worker with independently inspected journal bytes. Called only
// with s.mu held or before the server escapes its constructor.
func (s *Server) confirmLocked(ctx context.Context, persist bool) (bool, error) {
	g := s.guard
	next, committed, err := g.inspect()
	if err != nil {
		return false, errUncertain
	}
	if err = s.syncLiveLocked(ctx); err != nil {
		return false, err
	}
	stats, err := s.conn.Stats(ctx)
	if err != nil {
		return false, err
	}
	if stats.Status != wire.StatusOk || stats.WalLSN != next.LSN || stats.StateHash != s.stateHash ||
		stats.AbortedBranches != 0 || stats.CommittedBranches != next.Tick || stats.ActiveBranches != next.Branches-next.Tick ||
		s.tick != next.Tick || s.walLsn != next.LSN ||
		(g.metadata != nil && next.LSN == g.d.Head.LSN && next.StateHash != s.stateHash) {
		return false, errUncertain
	}
	if g.d.Pending != "" {
		receipt, err := s.readReceiptLocked(ctx, g.d.Pending)
		if err != nil {
			return false, err
		}
		if committed != (receipt != nil) || (committed && *receipt != g.d.receipt()) {
			return false, errUncertain
		}
		if !committed {
			if _, found, err := s.rootValueLocked(ctx, tickKey(next.Tick+1)); err != nil || found {
				return false, errUncertain
			}
		}
	}
	if !persist {
		return committed, nil
	}
	// Even if death occurred after the commit record but before the original
	// fsync, do not acknowledge an observed result until this flush succeeds.
	flushed, err := s.conn.WalFlush(ctx)
	if err != nil {
		return false, err
	}
	if flushed.Status != wire.StatusOk || flushed.StateHash != s.stateHash || flushed.DetailU64 != next.LSN {
		return false, errUncertain
	}
	if g.superblock == nil {
		g.superblock, err = g.pin(superName, os.O_RDONLY)
		if err != nil {
			return false, errUncertain
		}
	}
	seal, err := g.readSeal()
	if err != nil || !seal.covers(next) || seal.Hash != s.stateHash {
		return false, errUncertain
	}
	checked, again, err := g.inspect()
	if err != nil || checked != next || again != committed {
		return false, errUncertain
	}
	if g.d.Pending != "" || g.metadata == nil {
		next.StateHash = s.stateHash
		updated := g.d
		updated.Head = next
		updated.Pending = ""
		if err := g.save(updated); err != nil {
			return false, errUncertain
		}
	}
	return committed, nil
}

func (s *Server) confirm(seal bool) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.confirmLocked(ctx, seal)
}

// Failed IPC alone cannot authorize a second mutation. An observed child
// exit is required, followed by a fresh lease, replay, root reads and flush.
func (s *Server) supervisedRestartLocked() (bool, error) {
	g := s.guard
	s.liveVerified = false
	if g.failure != nil {
		return false, g.failure
	}
	select {
	case <-s.worker.Done():
	case <-time.After(250 * time.Millisecond):
		return false, s.unavailableLocked(errUncertain)
	}
	for g.attempts < s.cfg.Supervision.MaxRestarts {
		if _, _, err := g.inspect(); err != nil {
			return false, s.unavailableLocked(errUncertain)
		}
		g.attempts++
		s.publishCountersLocked()
		if s.conn != nil {
			_ = s.conn.Close()
			s.conn = nil
		}
		if err := s.worker.Respawn(context.Background()); err != nil {
			continue
		}
		g.workerStarts = s.worker.RestartCount()
		s.publishCountersLocked()
		s.tap = ipc.NewWireTap(256)
		s.conn = ipc.NewFrameConn(s.worker.Conn(), 128, s.tap)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		err := s.conn.Ping(ctx)
		cancel()
		if err != nil {
			_ = s.worker.KillHard()
			continue
		}
		winner, err := s.confirm(true)
		if err != nil {
			return false, s.unavailableLocked(errUncertain)
		}
		s.crashesHealed++
		s.publishCountersLocked()
		s.lastEvent = fmt.Sprintf("verified worker restart at workflow tick %d and LSN %d", s.tick, s.walLsn)
		return winner, nil
	}
	return false, s.unavailableLocked(errExhausted)
}

// One watcher per daemon. The generation channel prevents a queued old exit
// from restarting a worker that an in-flight HTTP call already recovered.
func (s *Server) monitor(done <-chan struct{}) {
	for {
		select {
		case <-s.guard.stop:
			return
		case <-done:
		}
		s.mu.Lock()
		if s.closed || s.guard.failure != nil {
			s.mu.Unlock()
			return
		}
		if done == s.worker.Done() {
			if _, err := s.supervisedRestartLocked(); err != nil {
				s.mu.Unlock()
				return
			}
		}
		done = s.worker.Done()
		s.mu.Unlock()
	}
}

func (s *Server) supervisedStepLocked(id string) (*StepReceipt, bool, error) {
	g := s.guard
	for {
		if s.closed {
			return nil, false, errors.New("server closed")
		}
		if g.failure != nil {
			return nil, false, g.failure
		}
		// A slow read-only probe owns no pending mutation. Leave a paused
		// worker and its restart budget intact. An observed exit still uses
		// the regular journal reconciliation path below.
		err := s.operatorReadyLocked()
		if errors.Is(err, errWorkerStalled) {
			return nil, false, err
		}
		if g.failure != nil {
			return nil, false, g.failure
		}
		if err == nil {
			_, err = s.confirm(false)
		}
		if err != nil {
			if errors.Is(err, errUncertain) {
				return nil, false, s.unavailableLocked(errUncertain)
			}
			if _, err = s.supervisedRestartLocked(); err != nil {
				return nil, false, err
			}
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		saved, err := s.readReceiptLocked(ctx, id)
		cancel()
		if err != nil {
			if _, err = s.supervisedRestartLocked(); err != nil {
				return nil, false, err
			}
			continue
		}
		if saved != nil {
			return saved, false, nil
		}
		pending := g.d
		pending.Pending = id
		size := pending.Head.Size
		for _, record := range pending.transition(false) {
			size += uint64(len(record))
		}
		if size > maxWorkflowBytes {
			return nil, false, errFull
		}
		if g.save(pending) != nil {
			return nil, false, s.unavailableLocked(errUncertain)
		}
		expected := pending.receipt()
		result, replayed, err := s.liveStepLocked(id)
		if err == nil {
			if result == nil || *result != expected || replayed {
				return nil, false, s.unavailableLocked(errUncertain)
			}
			var committed bool
			committed, err = s.confirm(true)
			if err == nil {
				if !committed {
					return nil, false, s.unavailableLocked(errUncertain)
				}
				return &expected, true, nil
			}
			if errors.Is(err, errUncertain) {
				return nil, false, s.unavailableLocked(errUncertain)
			}
		}
		committed, err := s.supervisedRestartLocked()
		if err != nil {
			return nil, false, err
		}
		if committed {
			return &expected, true, nil
		}
		// A strict private prefix was verified. Start a fresh branch, with a
		// new group derived from its latest WAL LSN. Attempts never reset.
	}
}

func (s *Server) handleSupervisedStep(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req, err := decodeControl(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil || req.Action != "step" || req.RequestID == "" || r.URL.RawQuery != "" {
		http.Error(w, "named step required", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	receipt, changed, err := s.supervisedStepLocked(req.RequestID)
	if err == nil && changed {
		s.broadcast(s.snapshotLocked())
	}
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, SupervisedReceipt{Tenant: s.cfg.Supervision.Tenant, Receipt: *receipt})
}

func requireNamedStep(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "use the supervised named step endpoint", http.StatusConflict)
}

// Reads must not continue serving a stale, healthy snapshot after an out-of-band
// file or directory replacement. Never inspect concurrently with a live step.
func (s *Server) checkSupervisedReadLocked() {
	if s.guard != nil && !s.closed && s.guard.failure == nil {
		if _, _, err := s.guard.inspect(); err != nil {
			s.unavailableLocked(errUncertain)
		}
	}
}
