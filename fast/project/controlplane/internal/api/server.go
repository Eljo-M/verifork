package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ipc"
	"github.com/Eljo-M/verifork/controlplane/internal/supervisor"
	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

// ServerConfig configures the VeriFork HTTP/SSE control-plane server.
type ServerConfig struct {
	CoalesceSteps bool
	Supervision Supervision
	WebDir      string
	WorkerBin   string
	DataDir     string
	Seed        uint64
}

// WiretapFrame records a recent binary IPC frame exchanged with the C++20 worker.
type WiretapFrame struct {
	Direction string `json:"direction,omitempty"`
	RequestID uint64 `json:"request_id,omitempty"`
	CRCValid  bool   `json:"crc_valid,omitempty"`
	Seq       uint64 `json:"seq"`
	Timestamp string `json:"timestamp"`
	Opcode    uint16 `json:"opcode"`
	OpcodeStr string `json:"opcode_str"`
	Length    int    `json:"length"`
	HexPrefix string `json:"hex_prefix"`
	Detail    string `json:"detail"`
}

// StepReceipt identifies the original commit, even after the workflow advances.
type StepReceipt struct {
	RequestID string `json:"request_id"`
	Tick      uint64 `json:"tick"`
	BranchID  uint64 `json:"branch_id"`
}

// StateSnapshot is the JSON payload returned by /api/v1/state, /api/v1/control, and SSE updates.
type StateSnapshot struct {
	Receipt           *StepReceipt   `json:"receipt,omitempty"`
	Replayed          bool           `json:"replayed,omitempty"`
	Mode              string         `json:"mode"`
	Seed              string         `json:"seed"`
	Tick              uint64         `json:"tick"`
	Epoch             uint64         `json:"epoch"`
	CommittedBranches uint64         `json:"committed_branches"`
	AbortedBranches   uint64         `json:"aborted_branches"`
	BlockedDuplicates uint64         `json:"blocked_duplicates"`
	TaintBlocked      uint64         `json:"taint_blocked"`
	CrashesHealed     uint64         `json:"crashes_healed"`
	WalLsn            uint64         `json:"wal_lsn"`
	StateHash         string         `json:"state_hash"`
	InvariantsOK      bool           `json:"invariants_ok"`
	WorkerAlive       bool           `json:"worker_alive"`
	WorkerPID         int            `json:"worker_pid"`
	WorkerRestarts    uint64         `json:"worker_restarts"`
	LastEvent         string         `json:"last_event"`
	Wiretap           []WiretapFrame `json:"wiretap"`
}

// Server serves the VeriFork REST API, SSE telemetry stream, and Time-Travel Observatory UI.
type Server struct {
	cfg   ServerConfig
	guard *guard
	steps stepGroup

	mu           sync.Mutex
	worker       *supervisor.WorkerProcess
	conn         *ipc.FrameConn
	tap          *ipc.WireTap
	tempDataDir  string
	rootBranch   uint64
	liveVerified bool

	tick              uint64
	epoch             uint64
	committedBranches uint64
	abortedBranches   uint64
	blockedDuplicates uint64
	taintBlocked      uint64
	crashesHealed     uint64
	walLsn            uint64
	stateHash         uint64
	lastEvent         string
	wiretap           []WiretapFrame

	subMu       sync.Mutex
	subscribers map[chan StateSnapshot]struct{}
	closed      bool
}

// NewServer initializes the VeriFork API server and optionally spawns the C++20 worker binary.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Seed == 0 {
		cfg.Seed = 0x56464B3120261211
	}
	g, err := openGuard(cfg)
	if err != nil {
		return nil, err
	}
	ready := false
	defer func() {
		if !ready && g != nil {
			g.close()
		}
	}()
	s := &Server{
		guard:       g,
		cfg:         cfg,
		rootBranch:  1,
		epoch:       1,
		walLsn:      1,
		stateHash:   0x849b1445c5c9df72 ^ cfg.Seed,
		lastEvent:   "initialized",
		subscribers: make(map[chan StateSnapshot]struct{}),
	}

	if cfg.WorkerBin != "" {
		dataDir := cfg.DataDir
		if dataDir == "" {
			tmp, err := os.MkdirTemp("", "veriforkd-wal-*")
			if err != nil {
				return nil, fmt.Errorf("create temp data dir: %w", err)
			}
			dataDir = tmp
			s.tempDataDir = tmp
		}
		wp := supervisor.NewWorkerProcess(supervisor.Config{
			WorkerBin: cfg.WorkerBin,
			DataDir:   dataDir,
			Seed:      cfg.Seed,
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := wp.Start(context.Background()); err != nil {
			s.cleanupTempDir()
			return nil, fmt.Errorf("start verifork_worker: %w", err)
		}
		tap := ipc.NewWireTap(256)
		fc := ipc.NewFrameConn(wp.Conn(), 128, tap)
		if err := fc.Ping(ctx); err != nil {
			_ = fc.Close()
			_ = wp.GracefulStop(2 * time.Second)
			s.cleanupTempDir()
			return nil, fmt.Errorf("worker ping failed: %w", err)
		}
		s.worker = wp
		s.conn = fc
		s.tap = tap
		if err := s.syncLiveLocked(ctx); err != nil {
			s.Close()
			return nil, fmt.Errorf("recover worker workflow: %w", err)
		}
		s.lastEvent = "live C++20 worker connected over AF_UNIX socketpair"
	}

	if g != nil {
		if _, err := s.confirm(true); err != nil {
			s.unavailableLocked(errUncertain)
			s.Close()
			return nil, fmt.Errorf("cannot verify supervised history: %w", err)
		}
		s.publishCountersLocked()
		go s.monitor(s.worker.Done())
	}
	ready = true
	return s, nil
}

func (s *Server) cleanupTempDir() {
	if s.tempDataDir != "" {
		_ = os.RemoveAll(s.tempDataDir)
		s.tempDataDir = ""
	}
}

// Close shuts down any supervised C++20 worker and closes active SSE subscribers.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.guard != nil {
		close(s.guard.stop)
		if _, _, err := s.guard.inspect(); s.worker != nil && (err != nil || !s.liveVerified || s.guard.failure != nil) {
			_ = s.worker.KillHard()
		}
	}
	wp := s.worker
	fc := s.conn
	s.worker = nil
	s.conn = nil
	s.mu.Unlock()

	if fc != nil {
		_ = fc.Close()
	}
	if wp != nil {
		_ = wp.GracefulStop(2 * time.Second)
	}
	s.cleanupTempDir()
	if s.guard != nil {
		s.guard.close()
	}

	s.subMu.Lock()
	for ch := range s.subscribers {
		close(ch)
		delete(s.subscribers, ch)
	}
	s.subMu.Unlock()
}

// Handler returns the HTTP handler with strict security headers applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealth)
	mux.HandleFunc("/api/v1/health", s.handleHealth)
	mux.HandleFunc("/api/v1/state", s.handleState)
	mux.HandleFunc("/api/v1/wiretap", s.handleWiretap)
	if s.guard != nil {
		mux.HandleFunc("/api/v1/supervised-step", s.handleSupervisedStep)
		mux.HandleFunc("/livez", s.handleProcessLive)
		mux.HandleFunc("/readyz", s.handleHealth)
		mux.HandleFunc("/api/v1/control", requireNamedStep)
		mux.HandleFunc("/api/v1/faults", requireNamedStep)
	} else {
		mux.HandleFunc("/api/v1/control", s.handleControl)
		mux.HandleFunc("/api/v1/faults", s.handleFaults)
	}
	mux.HandleFunc("/api/v1/stream", s.handleStream)
	mux.HandleFunc("/", s.handleIndex)
	if s.guard != nil {
		return withReadinessBudget(withSecurityHeaders(s.authenticate(mux)))
	}
	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	if s.cfg.WebDir == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("VeriFork Control Plane API"))
		return
	}
	indexPath := filepath.Join(s.cfg.WebDir, "index.html")
	data, err := os.ReadFile(indexPath)
	if err != nil {
		http.Error(w, "observatory index.html not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.guard != nil {
		payload, code := s.operatorHealth(r.Context())
		if code == http.StatusOK {
			if expired := probeExpired(r.Context()); expired != nil {
				payload, code = s.negativeHealth(expired)
			}
		}
		writeJSON(w, code, payload)
		return
	}
	s.mu.Lock()
	mode := "standalone"
	alive := true
	pid := 0
	if s.cfg.WorkerBin != "" {
		mode = "live_cpp20_ipc"
		alive = s.worker != nil && s.worker.Alive() && s.liveVerified
		if s.worker != nil {
			pid = s.worker.PID()
		}
	}
	alive = alive && !s.closed
	durable := alive && s.cfg.WorkerBin != "" && s.cfg.DataDir != "" && s.guard == nil
	epoch := s.epoch
	s.mu.Unlock()

	status, code := "ok", http.StatusOK
	if !alive {
		status, code = "unavailable", http.StatusServiceUnavailable
	}
	payload := map[string]interface{}{
		"status":        status,
		"mode":          mode,
		"worker_alive":  alive,
		"durable_steps": durable,
		"worker_pid":    pid,
		"epoch":         epoch,
	}
	writeJSON(w, code, payload)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	if s.guard != nil && s.operatorReadyLocked() != nil {
		s.mu.Unlock()
		http.Error(w, "worker state unavailable", http.StatusServiceUnavailable)
		return
	}
	snap := s.snapshotLocked()
	s.mu.Unlock()
	if !snap.InvariantsOK {
		http.Error(w, "worker state unavailable", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleWiretap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	frames := s.framesLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"frames": frames,
	})
}

type controlRequest struct {
	RequestID string `json:"request_id,omitempty"`
	Action    string `json:"action"`
	Seed      uint64 `json:"seed,omitempty"`
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	req, err := decodeControl(http.MaxBytesReader(w, r.Body, 4096))
	if err != nil {
		http.Error(w, "invalid control request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "server closed", http.StatusServiceUnavailable)
		return
	}
	var receipt *StepReceipt
	var replay bool
	switch req.Action {
	case "step", "fork_commit":
		if req.RequestID != "" && (s.cfg.WorkerBin == "" || s.cfg.DataDir == "") {
			s.mu.Unlock()
			http.Error(w, "durable steps require a live worker and persistent data directory", http.StatusConflict)
			return
		}
		if s.cfg.WorkerBin != "" {
			receipt, replay, err = s.liveStepLocked(req.RequestID)
		} else {
			err = s.stepWorkflowLocked()
		}
	case "reset":
		if s.cfg.WorkerBin != "" {
			s.mu.Unlock()
			http.Error(w, "reset is unavailable for durable history", http.StatusConflict)
			return
		}
		if req.Seed != 0 {
			s.cfg.Seed = req.Seed
		}
		s.tick = 0
		s.committedBranches = 0
		s.abortedBranches = 0
		s.blockedDuplicates = 0
		s.taintBlocked = 0
		s.crashesHealed = 0
		s.walLsn = 1
		s.stateHash = 0x849b1445c5c9df72 ^ s.cfg.Seed
		s.wiretap = nil
		s.lastEvent = "state reset"
	default:
		s.mu.Unlock()
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	snap := s.snapshotLocked()
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	if !replay {
		s.broadcast(snap)
	}
	snap.Receipt, snap.Replayed = receipt, replay
	writeJSON(w, http.StatusOK, snap)
}

type faultRequest struct {
	Kind string `json:"kind"`
}

func (s *Server) handleFaults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req faultRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		http.Error(w, "server closed", http.StatusServiceUnavailable)
		return
	}
	if s.cfg.WorkerBin != "" && req.Kind != "sigkill" && req.Kind != "crash" {
		s.mu.Unlock()
		http.Error(w, "synthetic faults require standalone mode", http.StatusBadRequest)
		return
	}
	err := s.injectFaultLocked(req.Kind)
	snap := s.snapshotLocked()
	s.mu.Unlock()

	if err != nil {
		code := http.StatusBadRequest
		if s.cfg.WorkerBin != "" {
			code = http.StatusServiceUnavailable
		}
		http.Error(w, err.Error(), code)
		return
	}
	s.broadcast(snap)
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.mu.Lock()
	if s.closed || (s.guard != nil && s.operatorReadyLocked() != nil) {
		s.mu.Unlock()
		http.Error(w, "worker stream unavailable", http.StatusServiceUnavailable)
		return
	}
	initSnap := s.snapshotLocked()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan StateSnapshot, 16)
	s.subMu.Lock()
	s.subscribers[ch] = struct{}{}
	s.subMu.Unlock()
	s.mu.Unlock()

	defer func() {
		s.subMu.Lock()
		delete(s.subscribers, ch)
		s.subMu.Unlock()
	}()

	if b, err := json.Marshal(initSnap); err == nil {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case snap, open := <-ch:
			if !open {
				return
			}
			if b, err := json.Marshal(snap); err == nil {
				_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				flusher.Flush()
			}
		}
	}
}

// Standalone simulation only. Durable mode uses liveStepLocked.
func (s *Server) stepWorkflowLocked() error {
	s.tick++
	s.committedBranches++
	s.abortedBranches++
	s.walLsn += 4
	s.stateHash = (s.stateHash ^ (s.tick * 0x9E3779B97F4A7C15)) * 1099511628211
	s.recordWiretapLocked(wire.OpBranchCommit, nil, fmt.Sprintf("BRANCH_COMMIT tick=%d epoch=%d", s.tick, s.epoch))
	s.lastEvent = fmt.Sprintf("committed hedged branch at tick %d (epoch=%d)", s.tick, s.epoch)
	return nil
}

func (s *Server) injectFaultLocked(kind string) error {
	if s.cfg.WorkerBin != "" {
		return s.restartLiveLocked()
	}
	s.tick++
	switch kind {
	case "sigkill", "crash":
		s.epoch++
		s.crashesHealed++
		s.recordWiretapLocked(wire.OpWalFlush, nil, fmt.Sprintf("SIGKILL -> WAL recovery epoch=%d", s.epoch))
		s.lastEvent = fmt.Sprintf("SIGKILL injected -> WAL recovery restored LSN %d (epoch=%d)", s.walLsn, s.epoch)
	case "torn_wal":
		s.crashesHealed++
		s.recordWiretapLocked(wire.OpWalFlush, nil, fmt.Sprintf("TORN_WAL 512B CRC32C truncation LSN=%d", s.walLsn))
		s.lastEvent = fmt.Sprintf("512B torn WAL tail detected via CRC32C and truncated cleanly at LSN %d", s.walLsn)
	case "ambiguous", "timeout":
		s.blockedDuplicates++
		s.recordWiretapLocked(wire.OpEffectAck, nil, "VERIFY-WAIT-KEY reconciled ambiguous timeout (0 duplicates)")
		s.lastEvent = "ambiguous tool timeout reconciled via Verify-Wait-Key (0 duplicate side effects)"
	case "taint", "injection":
		s.taintBlocked++
		s.recordWiretapLocked(wire.OpIfcCheck, nil, "IFC_TAINT_DENIED prompt-injection exfiltration blocked")
		s.lastEvent = "prompt-injection data+control taint blocked at privileged sink"
	case "zombie", "stale_epoch":
		s.epoch++
		s.recordWiretapLocked(wire.OpBranchCommit, nil, fmt.Sprintf("ERR_STALE_EPOCH rejected zombie epoch=%d", s.epoch-1))
		s.lastEvent = fmt.Sprintf("zombie worker stale epoch %d fenced by epoch %d", s.epoch-1, s.epoch)
	default:
		return fmt.Errorf("unsupported fault kind: %q", kind)
	}
	s.stateHash = (s.stateHash ^ (s.tick * 0x517cc1b727220a95)) * 1099511628211
	return nil
}

func (s *Server) recordWiretapLocked(opcode uint16, payload []byte, detail string) {
	raw, _ := wire.EncodeFrame(opcode, 0, s.tick, payload)
	preview := raw
	if len(preview) > 32 {
		preview = preview[:32]
	}
	frame := WiretapFrame{
		Seq:       s.tick,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Opcode:    opcode,
		OpcodeStr: opcodeName(opcode),
		Length:    len(raw),
		HexPrefix: hex.EncodeToString(preview),
		Detail:    detail,
	}
	s.wiretap = append(s.wiretap, frame)
	if len(s.wiretap) > 32 {
		s.wiretap = s.wiretap[len(s.wiretap)-32:]
	}
}

func opcodeName(op uint16) string {
	switch op {
	case wire.OpPing:
		return "PING"
	case wire.OpBranchFork:
		return "BRANCH_FORK"
	case wire.OpBranchCommit:
		return "BRANCH_COMMIT"
	case wire.OpBranchAbort:
		return "BRANCH_ABORT"
	case wire.OpKvPut:
		return "KV_PUT"
	case wire.OpEffectStage:
		return "EFFECT_STAGE"
	case wire.OpEffectAck:
		return "EFFECT_ACK"
	case wire.OpIfcCheck:
		return "IFC_CHECK"
	case wire.OpWalFlush:
		return "WAL_FLUSH"
	default:
		return fmt.Sprintf("0x%04x", op)
	}
}

func (s *Server) snapshotLocked() StateSnapshot {
	mode := "standalone"
	alive := true
	pid := 0
	var restarts uint64
	if s.cfg.WorkerBin != "" {
		mode = "live_cpp20_ipc"
		alive = s.worker != nil && s.worker.Alive()
		if s.worker != nil {
			pid = s.worker.PID()
			restarts = s.worker.RestartCount()
		}
	}
	frames := s.framesLocked()
	return StateSnapshot{
		Mode:              mode,
		Seed:              fmt.Sprintf("0x%016x", s.cfg.Seed),
		Tick:              s.tick,
		Epoch:             s.epoch,
		CommittedBranches: s.committedBranches,
		AbortedBranches:   s.abortedBranches,
		BlockedDuplicates: s.blockedDuplicates,
		TaintBlocked:      s.taintBlocked,
		CrashesHealed:     s.crashesHealed,
		WalLsn:            s.walLsn,
		StateHash:         fmt.Sprintf("0x%016x", s.stateHash),
		InvariantsOK:      !s.closed && alive && (s.cfg.WorkerBin == "" || s.liveVerified),
		WorkerAlive:       alive,
		WorkerPID:         pid,
		WorkerRestarts:    restarts,
		LastEvent:         s.lastEvent,
		Wiretap:           frames,
	}
}

func (s *Server) broadcast(snap StateSnapshot) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for ch := range s.subscribers {
		select {
		case ch <- snap:
		default:
		}
	}
}

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
