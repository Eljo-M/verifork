package ctl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSupervisedClientChecksTargetAndReceipt(t *testing.T) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(secret)
	for _, bad := range []string{"http://localhost:1234", "http://0.0.0.0:1234", "http://127.0.0.1:1234/path", "http://bad@127.0.0.1:1234", "http://127.0.0.1:1234/?query=1"} {
		if _, err := NewSupervisedClient(bad, "studio-a", token); err == nil {
			t.Fatal("invalid target accepted")
		}
	}
	var followed int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&followed, 1)
	}))
	defer other.Close()
	for _, mode := range []string{"tenant", "id", "tick", "branch", "redirect", "unavailable"} {
		t.Run(mode, func(t *testing.T) {
			svc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v1/supervised-step" || r.Header.Get("X-Verifork-Tenant") != "studio-a" ||
					r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("wrong local binding")
					return
				}
				text := `{"tenant":"studio-a","receipt":{"request_id":"draft","tick":1,"branch_id":2}}`
				switch mode {
				case "tenant":
					text = strings.Replace(text, "studio-a", "studio-b", 1)
				case "id":
					text = strings.Replace(text, "draft", "wrong", 1)
				case "tick":
					text = strings.Replace(text, ":1", ":0", 1)
				case "branch":
					text = strings.Replace(text, ":2", ":1", 1)
				case "redirect":
					http.Redirect(w, r, other.URL, 307)
					return
				case "unavailable":
					http.Error(w, "worker unavailable", 503)
					return
				}
				fmt.Fprint(w, text)
			}))
			defer svc.Close()
			c, err := NewSupervisedClient(svc.URL, "studio-a", token)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := c.Step(context.Background(), "draft"); err == nil {
				t.Fatal("accepted invalid supervised receipt")
			}
			if _, err := c.Step(context.Background(), ""); err == nil {
				t.Fatal("empty request accepted")
			}
		})
	}
	if atomic.LoadInt32(&followed) != 0 {
		t.Fatal("followed an unexpected redirect")
	}
}
