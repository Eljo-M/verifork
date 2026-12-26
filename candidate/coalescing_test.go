package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type flightFixture struct {
	*Server
	token  string
	events chan StateSnapshot
}

func newFlightFixture(t *testing.T, enabled bool) *flightFixture {
	t.Helper()
	cfg, token := rehearsalConfig(t)
	cfg.CoalesceSteps = enabled
	s, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	f := &flightFixture{s, token, make(chan StateSnapshot, 32)}
	s.subMu.Lock()
	s.subscribers[f.events] = struct{}{}
	s.subMu.Unlock()
	return f
}

func (f *flightFixture) request(id string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/supervised-step", strings.NewReader(
		fmt.Sprintf("{\"action\":\"step\",\"request_id\":%q}", id)))
	req.Header.Set("Authorization", "Bearer "+f.token)
	req.Header.Set("X-Verifork-Tenant", f.cfg.Supervision.Tenant)
	return req
}

type flightReply chan *httptest.ResponseRecorder

func (f *flightFixture) send(req *http.Request) flightReply {
	ch := make(flightReply, 1)
	go func() {
		w := httptest.NewRecorder()
		f.Handler().ServeHTTP(w, req)
		ch <- w
	}()
	return ch
}

func (ch flightReply) result(t *testing.T, code int) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case w := <-ch:
		if w.Code != code {
			t.Fatalf("HTTP status %d, expected %d", w.Code, code)
		}
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("request did not complete")
		return nil
	}
}

func (ch flightReply) receipt(t *testing.T, id string) StepReceipt {
	t.Helper()
	var out SupervisedReceipt
	if err := json.Unmarshal(ch.result(t, 200).Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Tenant != "studio" || out.Receipt.RequestID != id || out.Receipt.Tick == 0 || out.Receipt.BranchID == 0 {
		t.Fatal("mismatched receipt")
	}
	return out.Receipt
}

// Block the leader before the durable decision. Wait for actual joins, so a
// serial replay or a lucky scheduler cannot make the overlap assertions pass.
func (f *flightFixture) hold() func() {
	f.mu.Lock()
	var once sync.Once
	return func() { once.Do(f.mu.Unlock) }
}

func (f *flightFixture) joined(t *testing.T, id string, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		f.steps.mu.Lock()
		got := -1
		if entry := f.steps.active[id]; entry != nil {
			got = entry.joined
		}
		f.steps.mu.Unlock()
		if got == want {
			return
		}
		if got > want || time.Now().After(deadline) {
			t.Fatalf("%s joins %d expected %d", id, got, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func (f *flightFixture) check(t *testing.T, ticks int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.steps.mu.Lock()
	defer f.steps.mu.Unlock()
	if len(f.steps.active) != 0 || f.guard.attempts != 0 || f.guard.workerStarts != 0 ||
		f.tick != uint64(ticks) || len(f.events) != ticks || f.guard.d.Pending != "" {
		t.Fatalf("active=%d attempts=%d restarts=%d tick=%d broadcasts=%d pending=%v",
			len(f.steps.active), f.guard.attempts, f.guard.workerStarts, f.tick, len(f.events), f.guard.d.Pending != "")
	}
}

func TestCoalescingDistinctAndDuplicate(t *testing.T) {
	f := newFlightFixture(t, true)
	release := f.hold()
	defer release()
	var a, b []flightReply
	for i := 0; i < 12; i++ {
		a = append(a, f.send(f.request("Cart-1")))
		b = append(b, f.send(f.request("cart-1")))
	}
	f.joined(t, "Cart-1", 11)
	f.joined(t, "cart-1", 11)
	release()
	first, second := a[0].receipt(t, "Cart-1"), b[0].receipt(t, "cart-1")
	if first.Tick+second.Tick != 3 || first.BranchID == second.BranchID {
		t.Fatal("distinct IDs shared a decision")
	}
	for i := 1; i < 12; i++ {
		if a[i].receipt(t, "Cart-1") != first || b[i].receipt(t, "cart-1") != second {
			t.Fatal("duplicate mismatch")
		}
	}
	if f.send(f.request("Cart-1")).receipt(t, "Cart-1") != first {
		t.Fatal("fresh replay differs")
	}
	f.check(t, 2)
}

func TestCoalescingValidationBeforeJoin(t *testing.T) {
	f := newFlightFixture(t, true)
	release := f.hold()
	defer release()
	send := func() *http.Request { return f.request("auth") }
	owner := f.send(send())
	f.joined(t, "auth", 0)
	r := send()
	r.Header.Del("Authorization")
	f.send(r).result(t, 401)
	r = send()
	r.Header.Set("X-Verifork-Tenant", "elsewhere")
	f.send(r).result(t, 401)
	r = send()
	r.Header.Add("Authorization", "Bearer "+f.token)
	f.send(r).result(t, 401)
	r = send()
	r.Method = "GET"
	f.send(r).result(t, 405)
	r = send()
	r.URL.RawQuery = "a=1"
	f.send(r).result(t, 400)
	for _, raw := range []string{
		"{\"request_id\":\"auth\",\"action\":\"step\",\"request_id\":\"auth\"}",
		"{\"request_id\":\"auth\",\"action\":\"step\",\"extra\":1}",
		"{\"request_id\":\"auth\",\"action\":\"step\",\"seed\":1}",
		"{\"request_id\":\"auth\",\"action\":\"step\"}{}",
		"{\"request_id\":\"auth\",\"action\":\"step\"}" + strings.Repeat(" ", 4096),
	} {
		r = httptest.NewRequest("POST", "/api/v1/supervised-step", strings.NewReader(raw))
		r.Header = send().Header
		f.send(r).result(t, 400)
	}
	f.joined(t, "auth", 0)
	release()
	owner.receipt(t, "auth")
	f.check(t, 1)
}

func TestCoalescingCanceledCaller(t *testing.T) {
	f := newFlightFixture(t, true)
	release := f.hold()
	defer release()
	start, cancelOwner := context.WithCancel(context.Background())
	defer cancelOwner()
	owner := f.send(f.request("live").WithContext(start))
	f.joined(t, "live", 0)
	wait, cancelWait := context.WithCancel(context.Background())
	defer cancelWait()
	dropped := f.send(f.request("live").WithContext(wait))
	f.joined(t, "live", 1)
	cancelWait()
	dropped.result(t, 503)
	cancelOwner()
	remaining := f.send(f.request("live"))
	f.joined(t, "live", 2)
	release()
	if owner.receipt(t, "live") != remaining.receipt(t, "live") {
		t.Fatal("decision lost")
	}
	f.check(t, 1)
}

func TestCoalescingFailureAndClose(t *testing.T) {
	f := newFlightFixture(t, true)
	release := f.hold()
	defer release()
	owner := f.send(f.request("blocked"))
	follower := f.send(f.request("blocked"))
	f.joined(t, "blocked", 1)
	f.guard.failure = errUncertain
	release()
	for _, ch := range []flightReply{owner, follower} {
		if strings.TrimSpace(ch.result(t, 503).Body.String()) != errUncertain.Error() {
			t.Fatal("wrong refusal")
		}
	}
	f.check(t, 0)
	f.Close()
	if strings.TrimSpace(f.send(f.request("blocked")).result(t, 503).Body.String()) != "server closed" {
		t.Fatal("cached refusal")
	}
	f.check(t, 0)
}

type stalledReply struct {
	*httptest.ResponseRecorder
	started, resume chan struct{}
}

func (w *stalledReply) WriteHeader(status int) {
	close(w.started)
	<-w.resume
	w.ResponseRecorder.WriteHeader(status)
}

func TestCoalescingRechecksStoreBeforeReplyDelivered(t *testing.T) {
	f := newFlightFixture(t, true)
	w := &stalledReply{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	var once sync.Once
	unblock := func() { once.Do(func() { close(w.resume) }) }
	defer unblock()
	returned := make(chan struct{})
	go func() {
		defer close(returned)
		f.Handler().ServeHTTP(w, f.request("stale"))
	}()
	select {
	case <-w.started:
	case <-time.After(5 * time.Second):
		t.Fatal("no response")
	}
	f.check(t, 1)
	// Only the disposable test store is damaged. A cache hit would hide it.
	path := filepath.Join(f.cfg.DataDir, journalName)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = file.Write([]byte{0xff})
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("fixture append failed")
	}
	f.send(f.request("stale")).result(t, 503)
	f.check(t, 1)
	unblock()
	select {
	case <-returned:
	case <-time.After(5 * time.Second):
		t.Fatal("writer stalled")
	}
	if w.Code != 200 {
		t.Fatal("original receipt lost")
	}
}

func TestCoalescingDisabled(t *testing.T) {
	f := newFlightFixture(t, false)
	a, b := f.send(f.request("old")), f.send(f.request("old"))
	if a.receipt(t, "old") != b.receipt(t, "old") {
		t.Fatal("legacy replay differs")
	}
	f.check(t, 1)
	if f.steps.active != nil {
		t.Fatal("default path allocated a group")
	}
}

func TestCoalescingWorkerExit(t *testing.T) {
	f := newFlightFixture(t, true)
	release := f.hold()
	defer release()
	old := f.worker.PID()
	if err := f.worker.KillHard(); err != nil {
		t.Fatal(err)
	}
	a, b := f.send(f.request("recover")), f.send(f.request("recover"))
	f.joined(t, "recover", 1)
	release()
	saved := a.receipt(t, "recover")
	if saved.Tick != 1 || saved != b.receipt(t, "recover") {
		t.Fatal("inconsistent recovery")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.steps.mu.Lock()
	defer f.steps.mu.Unlock()
	if f.worker.PID() == old || len(f.steps.active) != 0 || len(f.events) != 1 || f.tick != 1 ||
		f.walLsn != 5 || f.committedBranches != 1 || f.guard.attempts != 1 || f.guard.workerStarts != 1 ||
		f.crashesHealed != 1 || f.guard.failure != nil || f.guard.d.Pending != "" {
		t.Fatal("wrong restart, publication or commit accounting")
	}
}

func TestCoalescingSeparateServers(t *testing.T) {
	first, second := newFlightFixture(t, true), newFlightFixture(t, true)
	release := first.hold()
	defer release()
	owner := first.send(first.request("same"))
	first.joined(t, "same", 0)
	second.send(second.request("other")).receipt(t, "other")
	if second.send(second.request("same")).receipt(t, "same").Tick != 2 {
		t.Fatal("shared decision across stores")
	}
	first.joined(t, "same", 0)
	release()
	if owner.receipt(t, "same").Tick != 1 {
		t.Fatal("first store affected by second store")
	}
	first.check(t, 1)
	second.check(t, 2)
}
