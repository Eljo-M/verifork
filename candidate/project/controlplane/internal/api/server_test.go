package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestApiServerEndpointsAndSecurityHeaders(t *testing.T) {
	srv, err := NewServer(ServerConfig{Seed: 0x1234})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Healthz + Security headers
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers")
	}
	_ = resp.Body.Close()

	// 2. Step workflow
	stepResp, err := http.Post(ts.URL+"/api/v1/control", "application/json", bytes.NewBufferString(`{"action":"step"}`))
	if err != nil || stepResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/control step failed: %v", err)
	}
	var snap StateSnapshot
	if err := json.NewDecoder(stepResp.Body).Decode(&snap); err != nil {
		t.Fatalf("decode snap: %v", err)
	}
	_ = stepResp.Body.Close()
	if snap.CommittedBranches < 1 || !snap.InvariantsOK {
		t.Fatalf("unexpected snap after step: %+v", snap)
	}

	// 3. Inject fault
	fResp, err := http.Post(ts.URL+"/api/v1/faults", "application/json", bytes.NewBufferString(`{"kind":"taint"}`))
	if err != nil || fResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/faults failed: %v", err)
	}
	_ = fResp.Body.Close()
}
