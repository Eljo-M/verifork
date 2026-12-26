package api

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestoreSelectionBindsAllWorkerFiles(t *testing.T) {
	want := checkpointDigest([]byte("decision"), []byte("journal"), []byte("superblock"))
	for _, modified := range [][3]string{
		{"other", "journal", "superblock"},
		{"decision", "other", "superblock"},
		{"decision", "journal", "other"},
		{"journal", "decision", "superblock"},
	} {
		if checkpointDigest([]byte(modified[0]), []byte(modified[1]), []byte(modified[2])) == want {
			t.Fatal("file missing from selection")
		}
	}
}

func TestRestoreRequiresSelectedWorkflow(t *testing.T) {
	r := openRehearsal(t)
	cfg := r.cfg
	ctx := context.Background()
	if _, err := r.client.Step(ctx, "before"); err != nil {
		t.Fatal(err)
	}
	r.Close()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.Join(cfg.DataDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	fingerprint := func() string { return checkpointDigest(read(headName), read(journalName), read(superName)) }
	original := fingerprint()
	refuse := func(mode, digest string) {
		before := fingerprint()
		cfg.Supervision.Mode = mode
		cfg.Supervision.RestoreSHA256 = digest
		if s, err := NewServer(cfg); err == nil {
			s.Close()
			t.Fatal("workflow accepted despite bad selection")
		}
		if fingerprint() != before {
			t.Fatal("refusal changed workflow")
		}
	}
	for _, wrong := range []string{"", " ", strings.Repeat("A", 64), strings.Repeat("z", 64), strings.Repeat("0", 64)} {
		refuse("restore", wrong)
	}
	for _, mode := range []string{"init", "open", ""} {
		refuse(mode, original)
	}
	cfg.Supervision.Mode = "restore"
	cfg.Supervision.RestoreSHA256 = original
	server, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	server.mu.Lock()
	item, _, err := server.supervisedStepLocked("after")
	server.mu.Unlock()
	server.Close()
	if err != nil || item == nil || item.Tick != 2 {
		t.Fatalf("bad continuation %v %v", item, err)
	}
	refuse("restore", original)
	cfg.Supervision.RestoreSHA256 = fingerprint()
	final, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	final.Close()
}

func TestRestoreRejectsUnresolvedDecision(t *testing.T) {
	g := &guard{d: decision{Pending: "unknown"}}
	if err := g.verifySelection(strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "settled") {
		t.Fatal("pending history accepted as a cold checkpoint")
	}
}
