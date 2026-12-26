package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"syscall"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/ipc"
	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

// v2's wf/tick/<n> values remain ordinary user-visible workflow history.
// The cursor and optional receipt are written to the *same* private branch.
const cursorKey = "wf/control/v1/cursor"
const receiptPrefix = "wf/control/v1/requests/"

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)

type cursor struct {
	Seed     uint64 `json:"seed"`
	Tick     uint64 `json:"tick"`
	BranchID uint64 `json:"branch_id"`
}

func tickKey(n uint64) string   { return fmt.Sprintf("wf/tick/%d", n) }
func tickValue(n uint64) string { return fmt.Sprintf("committed-v%d", n) }

// A misspelled, duplicate or null request_id must never turn a retry into
// an anonymous mutation. The named operation has no implicit parameters.
func decodeControl(body io.Reader) (controlRequest, error) {
	var req controlRequest
	invalid := errors.New("invalid control request")
	decoder := json.NewDecoder(body)
	tok, err := decoder.Token()
	if err != nil || tok != json.Delim('{') {
		return req, invalid
	}
	seen := map[string]bool{}
	for decoder.More() {
		raw, err := decoder.Token()
		key, ok := raw.(string)
		if err != nil || !ok || seen[key] {
			return req, invalid
		}
		seen[key] = true
		switch key {
		case "action":
			if decoder.Decode(&req.Action) != nil || req.Action == "" {
				return req, invalid
			}
		case "request_id":
			if decoder.Decode(&req.RequestID) != nil || !validRequestID.MatchString(req.RequestID) {
				return req, invalid
			}
		case "seed":
			var seed *uint64
			if decoder.Decode(&seed) != nil || seed == nil {
				return req, invalid
			}
			req.Seed = *seed
		default:
			return req, invalid
		}
	}
	if tok, err = decoder.Token(); err != nil || tok != json.Delim('}') {
		return req, invalid
	}
	if _, err = decoder.Token(); err != io.EOF {
		return req, invalid
	}
	if !seen["action"] || (seen["request_id"] && req.Action != "step") || (seen["seed"] && req.Action != "reset") {
		return req, invalid
	}
	return req, nil
}

func (s *Server) rootValueLocked(ctx context.Context, key string) (string, bool, error) {
	val, err := s.conn.KvGet(ctx, wire.KvGetReq{BranchID: s.rootBranch, CapID: 1, FenceEpoch: s.epoch, Key: key})
	if err != nil {
		return "", false, fmt.Errorf("read worker state: %w", err)
	}
	if val.Status != wire.StatusOk || val.Taint != 0 {
		return "", false, fmt.Errorf("invalid workflow metadata status %d", val.Status)
	}
	return val.Value, val.Found, nil
}

func validJSONRecord(raw string, dst interface{}) bool {
	if json.Unmarshal([]byte(raw), dst) != nil {
		return false
	}
	encoded, err := json.Marshal(dst)
	return err == nil && string(encoded) == raw
}

func (s *Server) checkTickLocked(ctx context.Context, n uint64) error {
	value, ok, err := s.rootValueLocked(ctx, tickKey(n))
	if err != nil {
		return err
	}
	if !ok || value != tickValue(n) {
		return errors.New("committed workflow history missing or inconsistent")
	}
	return nil
}

func (s *Server) recoverTickLocked(ctx context.Context, st wire.StatsResp) (uint64, error) {
	raw, found, err := s.rootValueLocked(ctx, cursorKey)
	if err != nil {
		return 0, err
	}
	if found {
		var c cursor
		if !validJSONRecord(raw, &c) || c.Seed != s.cfg.Seed || c.Tick == 0 || c.Tick > st.CommittedBranches ||
			c.BranchID <= s.rootBranch || c.BranchID > st.WalLSN+1 {
			return 0, errors.New("invalid workflow cursor or mismatched seed")
		}
		return c.Tick, s.checkTickLocked(ctx, c.Tick)
	}
	// Legacy v2 has no cursor. Adopt only the exact contiguous history created
	// by its ordinary step. Do not overwrite an unexpected value at the next key.
	var n uint64
	for n < st.CommittedBranches {
		value, found, err := s.rootValueLocked(ctx, tickKey(n+1))
		if err != nil {
			return 0, err
		}
		if !found {
			break
		}
		if value != tickValue(n+1) {
			return 0, errors.New("unexpected value in legacy workflow history")
		}
		n++
	}
	return n, nil
}

func (s *Server) syncLiveLocked(ctx context.Context) error {
	s.liveVerified = false
	if s.conn == nil || s.worker == nil || !s.worker.Alive() {
		return errors.New("worker is unavailable")
	}
	st, err := s.conn.Stats(ctx)
	if err != nil {
		return fmt.Errorf("worker stats: %w", err)
	}
	if st.Status != wire.StatusOk || st.ActiveBranches == 0 || st.CommittedBranches > st.WalLSN {
		return errors.New("worker statistics are inconsistent")
	}
	tick, err := s.recoverTickLocked(ctx, st)
	if err != nil {
		return err
	}
	s.tick = tick
	s.committedBranches = st.CommittedBranches
	s.abortedBranches = st.AbortedBranches
	s.blockedDuplicates = st.BlockedDuplicates
	s.taintBlocked = st.TaintViolations
	s.walLsn = st.WalLSN
	s.stateHash = st.StateHash
	s.liveVerified = true
	return nil
}

func (s *Server) readReceiptLocked(ctx context.Context, id string) (*StepReceipt, error) {
	raw, found, err := s.rootValueLocked(ctx, receiptPrefix+id)
	if err != nil || !found {
		return nil, err
	}
	var receipt StepReceipt
	if !validJSONRecord(raw, &receipt) || receipt.RequestID != id || receipt.Tick == 0 ||
		receipt.Tick > s.tick || receipt.BranchID <= s.rootBranch || receipt.BranchID > s.walLsn+1 {
		return nil, errors.New("invalid durable workflow receipt")
	}
	if err := s.checkTickLocked(ctx, receipt.Tick); err != nil {
		return nil, err
	}
	return &receipt, nil
}

func (s *Server) liveStepLocked(id string) (*StepReceipt, bool, error) {
	if !s.liveVerified {
		return nil, false, errors.New("worker recovery required")
	}
	// Complete a started decision even if its HTTP response is lost.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.syncLiveLocked(ctx); err != nil {
		return nil, false, err
	}
	if id != "" {
		receipt, err := s.readReceiptLocked(ctx, id)
		if err != nil {
			return nil, false, err
		}
		if receipt != nil {
			return receipt, true, nil
		}
	}
	if s.walLsn > ^uint64(0)-1001 {
		return nil, false, errors.New("workflow sequence exhausted")
	}
	tick := s.tick + 1
	if _, found, err := s.rootValueLocked(ctx, tickKey(tick)); err != nil {
		return nil, false, err
	} else if found {
		return nil, false, errors.New("next workflow history key already occupied")
	}

	// A partially written branch may survive a crash without a winner. Derive
	// the next group from the recovered WAL, never from the process-local tick.
	group := uint64(1001) + s.walLsn
	previousLSN, previousCommits := s.walLsn, s.committedBranches
	s.liveVerified = false
	fork, err := s.conn.ForkBranch(ctx, wire.BranchForkReq{ParentBranch: s.rootBranch, ForkGroupID: group, FenceEpoch: s.epoch})
	if err != nil || fork.Status != wire.StatusOk || fork.NewBranch <= s.rootBranch {
		return nil, false, fmt.Errorf("worker fork failed: status=%d err=%v", fork.Status, err)
	}
	put := func(key, value string) error {
		r, err := s.conn.KvPut(ctx, wire.KvPutReq{BranchID: fork.NewBranch, CapID: 1, FenceEpoch: s.epoch, Key: key, Value: value})
		if err != nil || r.Status != wire.StatusOk {
			return fmt.Errorf("worker put failed: status=%d err=%v", r.Status, err)
		}
		return nil
	}
	if err := put(tickKey(tick), tickValue(tick)); err != nil {
		return nil, false, err
	}
	pos, err := json.Marshal(cursor{Seed: s.cfg.Seed, Tick: tick, BranchID: fork.NewBranch})
	if err != nil {
		return nil, false, err
	}
	if err := put(cursorKey, string(pos)); err != nil {
		return nil, false, err
	}
	var receipt *StepReceipt
	if id != "" {
		receipt = &StepReceipt{RequestID: id, Tick: tick, BranchID: fork.NewBranch}
		value, err := json.Marshal(receipt)
		if err != nil {
			return nil, false, err
		}
		if err := put(receiptPrefix+id, string(value)); err != nil {
			return nil, false, err
		}
	}
	committed, err := s.conn.CommitBranch(ctx, wire.BranchCommitReq{
		WinningBranch: fork.NewBranch, ForkGroupID: group, FenceEpoch: s.epoch,
	})
	if err != nil || committed.Status != wire.StatusOk {
		return nil, false, fmt.Errorf("worker commit outcome unknown: status=%d err=%v", committed.Status, err)
	}
	if err := s.syncLiveLocked(ctx); err != nil {
		return nil, false, err
	}
	if s.tick != tick || s.stateHash != committed.StateHash || s.walLsn <= previousLSN || s.committedBranches != previousCommits+1 {
		s.liveVerified = false
		return nil, false, errors.New("worker commit could not be verified")
	}
	if receipt != nil {
		stored, err := s.readReceiptLocked(ctx, id)
		if err != nil || stored == nil || *stored != *receipt {
			s.liveVerified = false
			return nil, false, errors.New("receipt not confirmed after worker commit")
		}
	}
	s.lastEvent = fmt.Sprintf("committed workflow tick %d on worker branch %d", tick, fork.NewBranch)
	return receipt, false, nil
}

func (s *Server) restartLiveLocked() error {
	before := s.snapshotLocked()
	s.liveVerified = false
	previous := s.conn
	s.conn = nil
	// Respawn kills the process first. Closing the IPC stream first would
	// allow an ordinary EOF and final flush before the intended crash.
	err := s.worker.Respawn(context.Background())
	if previous != nil {
		_ = previous.Close()
	}
	if err != nil {
		return fmt.Errorf("worker respawn: %w", err)
	}
	exit, ok := s.worker.LastExitErr().(*exec.ExitError)
	killed := ok && exit.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL
	s.tap = ipc.NewWireTap(256)
	s.conn = ipc.NewFrameConn(s.worker.Conn(), 128, s.tap)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.conn.Ping(ctx); err != nil {
		return fmt.Errorf("worker recovery ping: %w", err)
	}
	if err := s.syncLiveLocked(ctx); err != nil {
		return err
	}
	after := s.snapshotLocked()
	if before.InvariantsOK && (!killed || before.Tick != after.Tick || before.WalLsn != after.WalLsn ||
		before.StateHash != after.StateHash || before.CommittedBranches != after.CommittedBranches) {
		s.liveVerified = false
		return errors.New("worker restart did not confirm the prior committed state")
	}
	s.crashesHealed++
	s.lastEvent = fmt.Sprintf("worker recovered tick %d and WAL LSN %d", s.tick, s.walLsn)
	return nil
}

// Live frames are gathered by FrameConn itself. Expose bounded metadata
// without publishing user keys, values or raw payload bytes through HTTP.
func (s *Server) framesLocked() []WiretapFrame {
	if s.cfg.WorkerBin == "" {
		return append([]WiretapFrame{}, s.wiretap...)
	}
	entries := s.tap.Snapshot(32)
	frames := make([]WiretapFrame, 0, len(entries))
	for _, entry := range entries {
		frames = append(frames, WiretapFrame{
			Seq: entry.Seq, Timestamp: time.Unix(0, entry.TimestampNs).UTC().Format(time.RFC3339Nano),
			Opcode: entry.Opcode, OpcodeStr: entry.OpcodeName, Direction: entry.Direction,
			RequestID: entry.RequestID, CRCValid: entry.CRCValid,
			Length: wire.FrameHeaderSize + int(entry.PayloadLen) + wire.FrameTrailerSize,
			Detail: fmt.Sprintf("%s %s request=%d", entry.Direction, entry.OpcodeName, entry.RequestID),
		})
	}
	return frames
}
