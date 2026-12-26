package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"text/tabwriter"
	"time"
)

const (
	// DefaultAddr is the default HTTP base URL for veriforkd.
	DefaultAddr = "http://127.0.0.1:8090"

	// DefaultTimeout is the default per-request timeout applied when a caller
	// passes a context without a deadline.
	DefaultTimeout = 10 * time.Second

	maxErrorBodyBytes = 4096
)

// HealthStatus mirrors the JSON payload returned by GET /api/v1/health.
type HealthStatus struct {
	DurableSteps bool   `json:"durable_steps"`
	Status       string `json:"status"`
	Mode         string `json:"mode"`
	WorkerAlive  bool   `json:"worker_alive"`
	WorkerPID    int    `json:"worker_pid"`
	Epoch        uint64 `json:"epoch"`
}

// WiretapFrame mirrors a single binary IPC frame recorded by veriforkd.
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

// StateSnapshot mirrors the JSON payload returned by /api/v1/state, /api/v1/control, and /api/v1/faults.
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

type wiretapResponse struct {
	Frames []WiretapFrame `json:"frames"`
}

type controlRequest struct {
	RequestID string `json:"request_id,omitempty"`
	Action    string `json:"action"`
	Seed      uint64 `json:"seed,omitempty"`
}

type faultRequest struct {
	Kind string `json:"kind"`
}

// SmokeCheck records the outcome of an individual verification step inside RunSmoke.
type SmokeCheck struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// SmokeReport summarizes the end-to-end smoke verification run against veriforkd.
type SmokeReport struct {
	Passed         bool           `json:"passed"`
	DurationMs     int64          `json:"duration_ms"`
	StepsExecuted  int            `json:"steps_executed"`
	FaultsInjected []string       `json:"faults_injected"`
	WiretapFrames  int            `json:"wiretap_frames"`
	Health         *HealthStatus  `json:"health,omitempty"`
	FinalState     *StateSnapshot `json:"final_state,omitempty"`
	Checks         []SmokeCheck   `json:"checks"`
}

// APIError represents a non-2xx HTTP response returned by veriforkd.
type APIError struct {
	Method     string `json:"method"`
	Endpoint   string `json:"endpoint"`
	StatusCode int    `json:"status_code"`
	Message    string `json:"message"`
}

// Error implements the error interface.
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("veriforkd %s %s failed (status %d): %s", e.Method, e.Endpoint, e.StatusCode, e.Message)
	}
	return fmt.Sprintf("veriforkd %s %s failed (status %d)", e.Method, e.Endpoint, e.StatusCode)
}

// IsStatus reports whether err wraps an *APIError with the given HTTP status code.
func IsStatus(err error, code int) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == code
	}
	return false
}

// Client is a typed HTTP client for operating and inspecting veriforkd.
type Client struct {
	baseURL    string
	httpClient *http.Client
	timeout    time.Duration
}

// Option customizes a Client created by NewClient.
type Option func(*Client)

// WithHTTPClient overrides the underlying *http.Client used for requests.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithTimeout overrides the default per-request timeout applied when a caller's
// context does not already specify a deadline.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// NewClient creates a typed veriforkd HTTP client targeting baseURL.
// If baseURL is empty, DefaultAddr is used. If no scheme is provided, "http://" is prepended.
func NewClient(baseURL string, opts ...Option) (*Client, error) {
	raw := strings.TrimSpace(baseURL)
	if raw == "" {
		raw = DefaultAddr
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid base URL %q: %w", baseURL, err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (expected http or https)", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("invalid base URL %q: missing host", baseURL)
	}

	c := &Client{
		baseURL: strings.TrimRight(parsed.String(), "/"),
		timeout: DefaultTimeout,
		httpClient: &http.Client{
			Timeout: 0, // Enforced per-request via context deadline.
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// BaseURL returns the normalized base URL of the target veriforkd instance.
func (c *Client) BaseURL() string {
	return c.baseURL
}

// Health calls GET /api/v1/health and returns the daemon health status.
func (c *Client) Health(ctx context.Context) (*HealthStatus, error) {
	var out HealthStatus
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// State calls GET /api/v1/state and returns the full control-plane state snapshot.
func (c *Client) State(ctx context.Context) (*StateSnapshot, error) {
	var out StateSnapshot
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/state", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Wiretap calls GET /api/v1/wiretap and returns the recent binary IPC wiretap frames.
func (c *Client) Wiretap(ctx context.Context) ([]WiretapFrame, error) {
	var out wiretapResponse
	if err := c.doJSON(ctx, http.MethodGet, "/api/v1/wiretap", nil, &out); err != nil {
		return nil, err
	}
	if out.Frames == nil {
		return []WiretapFrame{}, nil
	}
	return out.Frames, nil
}

// Step advances the control-plane workflow by one hedged branch commit via POST /api/v1/control.
func (c *Client) Step(ctx context.Context) (*StateSnapshot, error) {
	var out StateSnapshot
	req := controlRequest{Action: "step"}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/control", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StepWithRequestID requests a durable step. Retry the same ID after an ambiguous response.
// The receipt describes the original commit. Other fields describe current worker state.
func (c *Client) StepWithRequestID(ctx context.Context, id string) (*StateSnapshot, error) {
	if id == "" {
		return nil, errors.New("step request ID is required")
	}
	// Old daemons silently ignore request_id. Check support before posting.
	health, err := c.Health(ctx)
	if err != nil {
		return nil, err
	}
	if !health.DurableSteps || health.Mode != "live_cpp20_ipc" || !health.WorkerAlive {
		return nil, errors.New("target does not advertise durable steps")
	}
	req := controlRequest{Action: "step", RequestID: id}
	var out StateSnapshot
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/control", req, &out); err != nil {
		return nil, err
	}
	if out.Receipt == nil || out.Receipt.RequestID != id || out.Receipt.Tick == 0 ||
		out.Receipt.Tick > out.Tick || out.Receipt.BranchID <= 1 || out.Mode != "live_cpp20_ipc" {
		return nil, errors.New("server did not confirm a matching durable step receipt")
	}
	return &out, nil
}

// Reset resets the control-plane simulation state via POST /api/v1/control.
// When seed is non-zero, veriforkd switches to the supplied 64-bit deterministic seed.
func (c *Client) Reset(ctx context.Context, seed uint64) (*StateSnapshot, error) {
	var out StateSnapshot
	req := controlRequest{
		Action: "reset",
		Seed:   seed,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/control", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// InjectFault injects a named fault (sigkill, torn_wal, ambiguous, taint, zombie) via POST /api/v1/faults.
func (c *Client) InjectFault(ctx context.Context, kind string) (*StateSnapshot, error) {
	trimmed := strings.TrimSpace(kind)
	if trimmed == "" {
		return nil, errors.New("fault kind must not be empty")
	}
	var out StateSnapshot
	req := faultRequest{Kind: trimmed}
	if err := c.doJSON(ctx, http.MethodPost, "/api/v1/faults", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RunSmoke executes an end-to-end verification sequence against veriforkd:
// health check, N workflow steps, representative fault injections, wiretap check,
// and invariant verification.
func (c *Client) RunSmoke(ctx context.Context, steps int) (*SmokeReport, error) {
	if steps <= 0 {
		return nil, fmt.Errorf("smoke steps must be positive, got %d", steps)
	}

	start := time.Now()
	report := &SmokeReport{
		Passed: true,
		Checks: make([]SmokeCheck, 0, 6),
	}

	record := func(name string, ok bool, detail string) {
		report.Checks = append(report.Checks, SmokeCheck{
			Name:   name,
			Passed: ok,
			Detail: detail,
		})
		if !ok {
			report.Passed = false
		}
	}

	health, err := c.Health(ctx)
	if err != nil {
		return nil, fmt.Errorf("smoke health check failed: %w", err)
	}
	report.Health = health
	healthOK := health.Status == "ok" && health.WorkerAlive
	record("health", healthOK, fmt.Sprintf("status=%s mode=%s worker_alive=%t epoch=%d",
		health.Status, health.Mode, health.WorkerAlive, health.Epoch))

	initial, err := c.State(ctx)
	if err != nil {
		return nil, fmt.Errorf("smoke initial state failed: %w", err)
	}

	var snap *StateSnapshot
	for i := 0; i < steps; i++ {
		snap, err = c.Step(ctx)
		if err != nil {
			return nil, fmt.Errorf("smoke step %d/%d failed: %w", i+1, steps, err)
		}
		report.StepsExecuted++
	}
	stepsOK := snap != nil && snap.Tick >= initial.Tick+uint64(steps) && snap.CommittedBranches >= initial.CommittedBranches+uint64(steps)
	record("workflow_steps", stepsOK, fmt.Sprintf("executed=%d tick=%d->%d committed=%d->%d",
		report.StepsExecuted, initial.Tick, snap.Tick, initial.CommittedBranches, snap.CommittedBranches))

	beforeFault := snap
	faultKinds := []string{"torn_wal", "ambiguous", "taint", "zombie"}
	if initial.Mode == "live_cpp20_ipc" {
		faultKinds = []string{"sigkill"}
	}
	for _, kind := range faultKinds {
		snap, err = c.InjectFault(ctx, kind)
		if err != nil {
			return nil, fmt.Errorf("smoke fault %q failed: %w", kind, err)
		}
		report.FaultsInjected = append(report.FaultsInjected, kind)
	}
	faultsOK := snap.CrashesHealed > initial.CrashesHealed &&
		snap.BlockedDuplicates > initial.BlockedDuplicates &&
		snap.TaintBlocked > initial.TaintBlocked &&
		snap.Epoch > initial.Epoch
	if initial.Mode == "live_cpp20_ipc" {
		faultsOK = snap.CrashesHealed > beforeFault.CrashesHealed && snap.WorkerRestarts > beforeFault.WorkerRestarts &&
			snap.WorkerPID != beforeFault.WorkerPID && snap.Tick == beforeFault.Tick &&
			snap.WalLsn == beforeFault.WalLsn && snap.StateHash == beforeFault.StateHash
	}
	record("fault_injection", faultsOK, fmt.Sprintf("healed=%d dedup=%d taint=%d epoch=%d->%d",
		snap.CrashesHealed, snap.BlockedDuplicates, snap.TaintBlocked, initial.Epoch, snap.Epoch))

	frames, err := c.Wiretap(ctx)
	if err != nil {
		return nil, fmt.Errorf("smoke wiretap check failed: %w", err)
	}
	report.WiretapFrames = len(frames)
	record("wiretap", len(frames) > 0, fmt.Sprintf("frames=%d", len(frames)))

	finalState, err := c.State(ctx)
	if err != nil {
		return nil, fmt.Errorf("smoke final state failed: %w", err)
	}
	report.FinalState = finalState
	record("invariants", finalState.InvariantsOK && finalState.WorkerAlive,
		fmt.Sprintf("invariants_ok=%t worker_alive=%t state_hash=%s",
			finalState.InvariantsOK, finalState.WorkerAlive, finalState.StateHash))

	report.DurationMs = time.Since(start).Milliseconds()
	return report, nil
}

func (c *Client) doJSON(ctx context.Context, method, endpoint string, reqBody interface{}, respOut interface{}) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline && c.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.timeout)
		defer cancel()
	}

	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal %s %s request: %w", method, endpoint, err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	fullURL := c.baseURL + endpoint
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return fmt.Errorf("build %s %s request: %w", method, endpoint, err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("request %s %s: %w", method, endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return parseAPIError(method, endpoint, resp)
	}

	if respOut == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	if err := json.NewDecoder(resp.Body).Decode(respOut); err != nil {
		return fmt.Errorf("decode %s %s response: %w", method, endpoint, err)
	}
	return nil
}

func parseAPIError(method, endpoint string, resp *http.Response) *APIError {
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
	msg := strings.TrimSpace(string(raw))

	// If the server returned a structured JSON error payload, extract its message.
	if strings.HasPrefix(msg, "{") {
		var payload struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if err := json.Unmarshal([]byte(msg), &payload); err == nil {
			if payload.Error != "" {
				msg = payload.Error
			} else if payload.Message != "" {
				msg = payload.Message
			}
		}
	}

	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	return &APIError{
		Method:     method,
		Endpoint:   endpoint,
		StatusCode: resp.StatusCode,
		Message:    msg,
	}
}

// FormatJSON writes v as pretty-printed indented JSON followed by a newline.
func FormatJSON(w io.Writer, v interface{}) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// FormatHealthTable renders a HealthStatus as an aligned key-value table.
func FormatHealthTable(w io.Writer, h *HealthStatus) error {
	if h == nil {
		return errors.New("health status is nil")
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "FIELD\tVALUE\n")
	fmt.Fprintf(tw, "Status\t%s\n", h.Status)
	fmt.Fprintf(tw, "Mode\t%s\n", h.Mode)
	fmt.Fprintf(tw, "Worker Alive\t%t\n", h.WorkerAlive)
	fmt.Fprintf(tw, "Worker PID\t%d\n", h.WorkerPID)
	fmt.Fprintf(tw, "Epoch\t%d\n", h.Epoch)
	return tw.Flush()
}

// FormatStateTable renders a StateSnapshot as an aligned key-value table.
func FormatStateTable(w io.Writer, s *StateSnapshot) error {
	if s == nil {
		return errors.New("state snapshot is nil")
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "FIELD\tVALUE\n")
	fmt.Fprintf(tw, "Mode\t%s\n", s.Mode)
	fmt.Fprintf(tw, "Seed\t%s\n", s.Seed)
	fmt.Fprintf(tw, "Tick\t%d\n", s.Tick)
	fmt.Fprintf(tw, "Epoch\t%d\n", s.Epoch)
	fmt.Fprintf(tw, "Committed Branches\t%d\n", s.CommittedBranches)
	fmt.Fprintf(tw, "Aborted Branches\t%d\n", s.AbortedBranches)
	fmt.Fprintf(tw, "Blocked Duplicates\t%d\n", s.BlockedDuplicates)
	fmt.Fprintf(tw, "Taint Blocked\t%d\n", s.TaintBlocked)
	fmt.Fprintf(tw, "Crashes Healed\t%d\n", s.CrashesHealed)
	fmt.Fprintf(tw, "WAL LSN\t%d\n", s.WalLsn)
	fmt.Fprintf(tw, "State Hash\t%s\n", s.StateHash)
	fmt.Fprintf(tw, "Invariants OK\t%t\n", s.InvariantsOK)
	fmt.Fprintf(tw, "Worker Alive\t%t\n", s.WorkerAlive)
	fmt.Fprintf(tw, "Worker PID\t%d\n", s.WorkerPID)
	fmt.Fprintf(tw, "Worker Restarts\t%d\n", s.WorkerRestarts)
	fmt.Fprintf(tw, "Wiretap Frames\t%d\n", len(s.Wiretap))
	fmt.Fprintf(tw, "Last Event\t%s\n", s.LastEvent)
	return tw.Flush()
}

// FormatWiretapTable renders a slice of WiretapFrame entries as an aligned table.
func FormatWiretapTable(w io.Writer, frames []WiretapFrame) error {
	if len(frames) == 0 {
		_, err := fmt.Fprintln(w, "No wiretap frames recorded.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "SEQ\tTIMESTAMP\tOPCODE\tLEN\tDETAIL\n")
	for _, f := range frames {
		fmt.Fprintf(tw, "%d\t%s\t%s (0x%04x)\t%d\t%s\n",
			f.Seq, f.Timestamp, f.OpcodeStr, f.Opcode, f.Length, f.Detail)
	}
	return tw.Flush()
}

// FormatSmokeTable renders a SmokeReport as an aligned verification summary table.
func FormatSmokeTable(w io.Writer, r *SmokeReport) error {
	if r == nil {
		return errors.New("smoke report is nil")
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	status := "PASS"
	if !r.Passed {
		status = "FAIL"
	}
	fmt.Fprintf(tw, "SMOKE RESULT\t%s (%dms, steps=%d, faults=%d, wiretap=%d)\n",
		status, r.DurationMs, r.StepsExecuted, len(r.FaultsInjected), r.WiretapFrames)
	fmt.Fprintf(tw, "CHECK\tSTATUS\tDETAIL\n")
	for _, chk := range r.Checks {
		mark := "PASS"
		if !chk.Passed {
			mark = "FAIL"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\n", chk.Name, mark, chk.Detail)
	}
	return tw.Flush()
}
