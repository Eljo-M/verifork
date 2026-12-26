package ctl_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/api"
	"github.com/Eljo-M/verifork/controlplane/internal/ctl"
)

func newTestServerAndClient(t *testing.T, seed uint64) (*api.Server, *httptest.Server, *ctl.Client) {
	t.Helper()

	srv, err := api.NewServer(api.ServerConfig{Seed: seed})
	if err != nil {
		t.Fatalf("api.NewServer failed: %v", err)
	}
	t.Cleanup(srv.Close)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	client, err := ctl.NewClient(ts.URL, ctl.WithTimeout(5*time.Second))
	if err != nil {
		t.Fatalf("ctl.NewClient failed: %v", err)
	}
	return srv, ts, client
}

func TestNewClientValidation(t *testing.T) {
	c, err := ctl.NewClient("")
	if err != nil {
		t.Fatalf("default addr failed: %v", err)
	}
	if c.BaseURL() != ctl.DefaultAddr {
		t.Fatalf("expected default base URL %q, got %q", ctl.DefaultAddr, c.BaseURL())
	}

	c2, err := ctl.NewClient("127.0.0.1:9090/")
	if err != nil {
		t.Fatalf("scheme-less addr failed: %v", err)
	}
	if c2.BaseURL() != "http://127.0.0.1:9090" {
		t.Fatalf("expected normalized URL, got %q", c2.BaseURL())
	}

	if _, err := ctl.NewClient("ftp://127.0.0.1:8090"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	if _, err := ctl.NewClient("http://"); err == nil {
		t.Fatal("expected error for missing host")
	}
}

func TestClientHealthStateStepResetAndWiretap(t *testing.T) {
	const initialSeed uint64 = 0x1122334455667788
	_, _, client := newTestServerAndClient(t, initialSeed)
	ctx := context.Background()

	health, err := client.Health(ctx)
	if err != nil {
		t.Fatalf("Health failed: %v", err)
	}
	if health.Status != "ok" || health.Mode != "standalone" || !health.WorkerAlive || health.Epoch != 1 {
		t.Fatalf("unexpected health response: %+v", health)
	}

	state0, err := client.State(ctx)
	if err != nil {
		t.Fatalf("State failed: %v", err)
	}
	if state0.Seed != "0x1122334455667788" || state0.Tick != 0 || !state0.InvariantsOK {
		t.Fatalf("unexpected initial state: %+v", state0)
	}

	frames0, err := client.Wiretap(ctx)
	if err != nil {
		t.Fatalf("initial Wiretap failed: %v", err)
	}
	if len(frames0) != 0 {
		t.Fatalf("expected 0 initial wiretap frames, got %d", len(frames0))
	}

	step1, err := client.Step(ctx)
	if err != nil {
		t.Fatalf("Step 1 failed: %v", err)
	}
	if step1.Tick != 1 || step1.CommittedBranches != 1 || step1.AbortedBranches != 1 {
		t.Fatalf("unexpected state after Step 1: %+v", step1)
	}
	if step1.StateHash == state0.StateHash {
		t.Fatalf("expected state hash to advance after Step 1")
	}

	step2, err := client.Step(ctx)
	if err != nil {
		t.Fatalf("Step 2 failed: %v", err)
	}
	if step2.Tick != 2 || step2.CommittedBranches != 2 {
		t.Fatalf("unexpected state after Step 2: %+v", step2)
	}

	frames, err := client.Wiretap(ctx)
	if err != nil {
		t.Fatalf("Wiretap failed: %v", err)
	}
	if len(frames) != 2 {
		t.Fatalf("expected 2 wiretap frames after 2 steps, got %d", len(frames))
	}
	if frames[0].OpcodeStr != "BRANCH_COMMIT" || frames[1].Seq != 2 {
		t.Fatalf("unexpected wiretap frames: %+v", frames)
	}

	const newSeed uint64 = 0xabcdef0123456789
	resetSnap, err := client.Reset(ctx, newSeed)
	if err != nil {
		t.Fatalf("Reset failed: %v", err)
	}
	if resetSnap.Tick != 0 || resetSnap.CommittedBranches != 0 || resetSnap.Seed != "0xabcdef0123456789" {
		t.Fatalf("unexpected state after Reset: %+v", resetSnap)
	}

	framesAfterReset, err := client.Wiretap(ctx)
	if err != nil {
		t.Fatalf("Wiretap after reset failed: %v", err)
	}
	if len(framesAfterReset) != 0 {
		t.Fatalf("expected 0 wiretap frames after reset, got %d", len(framesAfterReset))
	}
}

func TestClientInjectFaultAllKindsAndErrors(t *testing.T) {
	_, _, client := newTestServerAndClient(t, 0)
	ctx := context.Background()

	faults := []struct {
		kind           string
		expectedOpcode string
		check          func(t *testing.T, s *ctl.StateSnapshot)
	}{
		{
			kind:           "sigkill",
			expectedOpcode: "WAL_FLUSH",
			check: func(t *testing.T, s *ctl.StateSnapshot) {
				if s.CrashesHealed != 1 || s.Epoch != 2 {
					t.Fatalf("sigkill state mismatch: crashes=%d epoch=%d", s.CrashesHealed, s.Epoch)
				}
			},
		},
		{
			kind:           "torn_wal",
			expectedOpcode: "WAL_FLUSH",
			check: func(t *testing.T, s *ctl.StateSnapshot) {
				if s.CrashesHealed != 2 {
					t.Fatalf("torn_wal state mismatch: crashes=%d", s.CrashesHealed)
				}
			},
		},
		{
			kind:           "ambiguous",
			expectedOpcode: "EFFECT_ACK",
			check: func(t *testing.T, s *ctl.StateSnapshot) {
				if s.BlockedDuplicates != 1 {
					t.Fatalf("ambiguous state mismatch: blocked_duplicates=%d", s.BlockedDuplicates)
				}
			},
		},
		{
			kind:           "taint",
			expectedOpcode: "IFC_CHECK",
			check: func(t *testing.T, s *ctl.StateSnapshot) {
				if s.TaintBlocked != 1 {
					t.Fatalf("taint state mismatch: taint_blocked=%d", s.TaintBlocked)
				}
			},
		},
		{
			kind:           "zombie",
			expectedOpcode: "BRANCH_COMMIT",
			check: func(t *testing.T, s *ctl.StateSnapshot) {
				if s.Epoch != 3 {
					t.Fatalf("zombie state mismatch: epoch=%d", s.Epoch)
				}
			},
		},
	}

	for _, tc := range faults {
		snap, err := client.InjectFault(ctx, tc.kind)
		if err != nil {
			t.Fatalf("InjectFault(%q) failed: %v", tc.kind, err)
		}
		tc.check(t, snap)
		if len(snap.Wiretap) == 0 {
			t.Fatalf("expected wiretap frame after fault %q", tc.kind)
		}
		last := snap.Wiretap[len(snap.Wiretap)-1]
		if last.OpcodeStr != tc.expectedOpcode {
			t.Fatalf("fault %q: expected opcode %q, got %q", tc.kind, tc.expectedOpcode, last.OpcodeStr)
		}
	}

	// Empty fault kind is rejected client-side.
	if _, err := client.InjectFault(ctx, "   "); err == nil {
		t.Fatal("expected client-side validation error for empty fault kind")
	}

	// Unknown fault kind produces a structured 400 APIError.
	_, err := client.InjectFault(ctx, "cosmic_ray")
	if err == nil {
		t.Fatal("expected error for unsupported fault kind")
	}
	if !ctl.IsStatus(err, http.StatusBadRequest) {
		t.Fatalf("expected 400 APIError, got %v", err)
	}
	var apiErr *ctl.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *ctl.APIError, got %T", err)
	}
	if apiErr.Endpoint != "/api/v1/faults" || !strings.Contains(apiErr.Message, "unsupported fault kind") {
		t.Fatalf("unexpected APIError details: %+v", apiErr)
	}
}

func TestClientRunSmoke(t *testing.T) {
	_, _, client := newTestServerAndClient(t, 0)
	ctx := context.Background()

	if _, err := client.RunSmoke(ctx, 0); err == nil {
		t.Fatal("expected error for non-positive smoke steps")
	}

	report, err := client.RunSmoke(ctx, 4)
	if err != nil {
		t.Fatalf("RunSmoke failed: %v", err)
	}
	if !report.Passed {
		t.Fatalf("expected smoke report to pass: %+v", report)
	}
	if report.StepsExecuted != 4 || len(report.FaultsInjected) != 4 || report.WiretapFrames == 0 {
		t.Fatalf("unexpected smoke summary: %+v", report)
	}
	if report.FinalState == nil || !report.FinalState.InvariantsOK {
		t.Fatalf("expected valid final state in smoke report: %+v", report.FinalState)
	}
	for _, chk := range report.Checks {
		if !chk.Passed {
			t.Fatalf("expected smoke check %q to pass, detail=%q", chk.Name, chk.Detail)
		}
	}
}

func TestClientErrorHandlingTimeoutAndMalformedJSON(t *testing.T) {
	// 1. Structured JSON error body + 500 status code.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"worker crashed"}`))
		case "/api/v1/state":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{not-valid-json`))
		case "/api/v1/wiretap":
			time.Sleep(150 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"frames":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer errSrv.Close()

	client, err := ctl.NewClient(errSrv.URL, ctl.WithTimeout(50*time.Millisecond))
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	_, err = client.Health(context.Background())
	if !ctl.IsStatus(err, http.StatusInternalServerError) {
		t.Fatalf("expected 500 APIError, got %v", err)
	}
	if !strings.Contains(err.Error(), "worker crashed") {
		t.Fatalf("expected parsed JSON error message, got %q", err.Error())
	}

	if _, err := client.State(context.Background()); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("expected JSON decode error, got %v", err)
	}

	if _, err := client.Wiretap(context.Background()); err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on slow endpoint, got %v", err)
	}
}

func TestFormattingHelpers(t *testing.T) {
	_, _, client := newTestServerAndClient(t, 0)
	ctx := context.Background()

	report, err := client.RunSmoke(ctx, 2)
	if err != nil {
		t.Fatalf("RunSmoke failed: %v", err)
	}
	frames, err := client.Wiretap(ctx)
	if err != nil {
		t.Fatalf("Wiretap failed: %v", err)
	}

	var buf bytes.Buffer
	if err := ctl.FormatHealthTable(&buf, report.Health); err != nil {
		t.Fatalf("FormatHealthTable failed: %v", err)
	}
	if !strings.Contains(buf.String(), "standalone") {
		t.Fatalf("expected health table to contain mode, got:\n%s", buf.String())
	}

	buf.Reset()
	if err := ctl.FormatStateTable(&buf, report.FinalState); err != nil {
		t.Fatalf("FormatStateTable failed: %v", err)
	}
	if !strings.Contains(buf.String(), "State Hash") || !strings.Contains(buf.String(), "Invariants OK") {
		t.Fatalf("unexpected state table output:\n%s", buf.String())
	}

	buf.Reset()
	if err := ctl.FormatWiretapTable(&buf, frames); err != nil {
		t.Fatalf("FormatWiretapTable failed: %v", err)
	}
	if !strings.Contains(buf.String(), "BRANCH_COMMIT") {
		t.Fatalf("unexpected wiretap table output:\n%s", buf.String())
	}

	buf.Reset()
	if err := ctl.FormatWiretapTable(&buf, nil); err != nil {
		t.Fatalf("FormatWiretapTable(nil) failed: %v", err)
	}
	if !strings.Contains(buf.String(), "No wiretap frames") {
		t.Fatalf("unexpected empty wiretap output: %q", buf.String())
	}

	buf.Reset()
	if err := ctl.FormatSmokeTable(&buf, report); err != nil {
		t.Fatalf("FormatSmokeTable failed: %v", err)
	}
	if !strings.Contains(buf.String(), "PASS") {
		t.Fatalf("expected PASS in smoke table:\n%s", buf.String())
	}

	buf.Reset()
	if err := ctl.FormatJSON(&buf, report); err != nil {
		t.Fatalf("FormatJSON failed: %v", err)
	}
	var roundTrip ctl.SmokeReport
	if err := json.Unmarshal(buf.Bytes(), &roundTrip); err != nil {
		t.Fatalf("FormatJSON produced invalid JSON: %v", err)
	}
	if !roundTrip.Passed || roundTrip.StepsExecuted != 2 {
		t.Fatalf("unexpected JSON round-trip: %+v", roundTrip)
	}
}

func TestClientConcurrentOperationsRace(t *testing.T) {
	_, _, client := newTestServerAndClient(t, 0)
	ctx := context.Background()

	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers*4)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if _, err := client.Health(ctx); err != nil {
				errCh <- err
				return
			}
			if _, err := client.Step(ctx); err != nil {
				errCh <- err
				return
			}
			if id%2 == 0 {
				if _, err := client.InjectFault(ctx, "taint"); err != nil {
					errCh <- err
					return
				}
			} else {
				if _, err := client.InjectFault(ctx, "ambiguous"); err != nil {
					errCh <- err
					return
				}
			}
			if _, err := client.Wiretap(ctx); err != nil {
				errCh <- err
				return
			}
		}(i)
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent client error: %v", err)
	}

	snap, err := client.State(ctx)
	if err != nil {
		t.Fatalf("final State failed: %v", err)
	}
	if snap.CommittedBranches != workers || snap.TaintBlocked != workers/2 || snap.BlockedDuplicates != workers/2 {
		t.Fatalf("unexpected post-concurrency state: %+v", snap)
	}
}
