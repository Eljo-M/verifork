package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/Eljo-M/verifork/controlplane/internal/ctl"
)

type rehearsal struct {
	*Server
	token  string
	public *httptest.Server
	client *ctl.SupervisedClient
}

func rehearsalConfig(t *testing.T) (ServerConfig, string) {
	t.Helper()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(raw)
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	worker := os.Getenv("VERIFORK_WORKER_BIN")
	if worker == "" {
		t.Fatal("VERIFORK_WORKER_BIN must select the compiled native worker")
	}
	return ServerConfig{WorkerBin: worker, DataDir: root, Seed: 28103,
		Supervision: Supervision{Mode: "init", Tenant: "studio", TokenSHA256: digestOf([]byte(token)), MaxRestarts: 1}}, token
}

func openRehearsal(t *testing.T) *rehearsal {
	t.Helper()
	cfg, token := rehearsalConfig(t)
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	web := httptest.NewServer(srv.Handler())
	t.Cleanup(func() { web.Close(); srv.Close() })
	client, err := ctl.NewSupervisedClient(web.URL, cfg.Supervision.Tenant, token)
	if err != nil {
		t.Fatal(err)
	}
	return &rehearsal{Server: srv, token: token, public: web, client: client}
}

func (r *rehearsal) query(t *testing.T, path string, code int, duplicate bool) map[string]any {
	t.Helper()
	req, err := http.NewRequest("GET", r.public.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("X-Verifork-Tenant", "studio")
	if duplicate {
		req.Header.Add("X-Verifork-Tenant", "other")
	}
	res, err := r.public.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != code {
		t.Fatalf("%s returned %d", path, res.StatusCode)
	}
	if code == 401 {
		return nil
	}
	var out map[string]any
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestOperatorConfigurationBeforeEnrollment(t *testing.T) {
	for _, mode := range []string{"missing-worker", "negative-budget", "tenant", "missing-token", "directory-mode", "open-empty"} {
		t.Run(mode, func(t *testing.T) {
			cfg, _ := rehearsalConfig(t)
			switch mode {
			case "missing-worker":
				cfg.WorkerBin = filepath.Join(cfg.DataDir, "absent")
			case "negative-budget":
				cfg.Supervision.MaxRestarts = -1
			case "tenant":
				cfg.Supervision.Tenant = "bad/name"
			case "missing-token":
				cfg.Supervision.TokenSHA256 = ""
			case "directory-mode":
				if err := os.Chmod(cfg.DataDir, 0755); err != nil {
					t.Fatal(err)
				}
			case "open-empty":
				cfg.Supervision.Mode = "open"
			}
			if s, err := NewServer(cfg); err == nil {
				s.Close()
				t.Fatal("invalid setup admitted")
			}
			entries, err := os.ReadDir(cfg.DataDir)
			if err != nil || len(entries) > 0 {
				t.Fatal("unusable enrollment left files")
			}
		})
	}
}

func TestOperatorAuthenticatedReadiness(t *testing.T) {
	r := openRehearsal(t)
	for _, path := range []string{"/readyz", "/livez", "/healthz", "/api/v1/health", "/api/v1/state"} {
		r.query(t, path, 401, true)
	}
	if r.query(t, "/livez", 200, false)["alive"] != true {
		t.Fatal("not live")
	}
	sample := r.query(t, "/readyz", 200, false)
	for _, key := range []string{"worker_process_alive", "worker_responsive", "ready", "supervised_steps"} {
		if sample[key] != true {
			t.Fatal(key)
		}
	}
	for _, key := range []string{"committed_branches", "tick", "wal_lsn", "restart_attempts", "worker_probe_timeouts_total"} {
		if sample[key] != float64(0) {
			t.Fatal(key)
		}
	}
}

func TestOperatorRestartWithCompetingReadersAndWriters(t *testing.T) {
	r := openRehearsal(t)
	prior := r.worker.PID()
	events := make(chan StateSnapshot, 64)
	r.subMu.Lock()
	r.subscribers[events] = struct{}{}
	r.subMu.Unlock()
	if err := r.worker.KillHard(); err != nil {
		t.Fatal(err)
	}
	const n = 24
	var wg sync.WaitGroup
	barrier := make(chan struct{})
	receipts := make(chan ctl.SupervisedReceipt, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-barrier
			reply, err := r.client.Step(context.Background(), "publish-revision-7")
			if err != nil {
				t.Errorf("retry failed %v", err)
				return
			}
			receipts <- *reply
			state, err := r.client.State(context.Background())
			if err != nil || state.Tick != 1 || state.WorkerPID == prior || state.WorkerRestarts != 1 {
				t.Error("inconsistent state")
			}
		}()
	}
	close(barrier)
	wg.Wait()
	close(receipts)
	if len(receipts) != n || len(events) != 1 {
		t.Fatal("lost callers or duplicate publication")
	}
	event := <-events
	if event.Tick != 1 || event.CommittedBranches != 1 || event.WalLsn != 5 {
		t.Fatal("wrong publication")
	}
	var expected ctl.SupervisedReceipt
	for item := range receipts {
		if expected.Tenant == "" {
			expected = item
		}
		if item != expected || item.Tenant != "studio" || item.Receipt.Tick != 1 {
			t.Fatal("inconsistent receipt")
		}
	}
	sample := r.query(t, "/readyz", 200, false)
	for _, name := range []string{"tick", "committed_branches", "verified_recoveries", "worker_restarts", "restart_attempts"} {
		if sample[name] != float64(1) {
			t.Fatal(name)
		}
	}
	t.Log("callers=24 matching_receipts=24 publications=1 verified_recoveries=1")
}

func TestOperatorLostHistoryStopsReadiness(t *testing.T) {
	r := openRehearsal(t)
	if _, err := r.client.Step(context.Background(), "retained"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(r.cfg.DataDir, journalName)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)-1] ^= 1
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	sample := r.query(t, "/readyz", 503, false)
	if sample["ready"] != false || sample["reason"] != errUncertain.Error() || sample["restart_attempts"] != float64(0) {
		t.Fatal("failed storage misreported")
	}
	if _, ok := sample["wal_lsn"]; ok {
		t.Fatal("reported stale durable counters")
	}
	if r.query(t, "/livez", 200, false)["alive"] != true {
		t.Fatal("lost daemon liveness")
	}
	if _, err := r.client.Step(context.Background(), "blocked"); !ctl.IsStatus(err, 503) {
		t.Fatal("operation accepted after failure")
	}
}

func TestOperatorDefaultStandaloneStillAvailable(t *testing.T) {
	s, err := NewServer(ServerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	web := httptest.NewServer(s.Handler())
	defer web.Close()
	c, err := ctl.NewClient(web.URL, ctl.WithHTTPClient(web.Client()))
	if err != nil {
		t.Fatal(err)
	}
	state, err := c.Step(context.Background())
	if err != nil || state.Tick != 1 || state.Mode != "standalone" {
		t.Fatal("changed default behavior")
	}
}
