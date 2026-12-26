package supervisor

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/wire"
)

// TestHelperEchoProcess runs inside the re-exec'd child process to test fd 3 socketpair IPC.
func TestHelperEchoProcess(t *testing.T) {
	if os.Getenv("VERIFORK_SUPERVISOR_HELPER") != "1" {
		return
	}
	sock := os.NewFile(3, "fd3")
	defer sock.Close()
	for {
		f, _, err := wire.ReadFrame(sock)
		if err != nil {
			os.Exit(0)
		}
		op := f.Header.Opcode
		if op == wire.OpPing {
			op = wire.OpPong
		}
		if _, err := wire.WriteFrame(sock, op, wire.FlagNone, f.Header.RequestID, f.Payload); err != nil {
			os.Exit(1)
		}
	}
}

func TestWorkerSupervisorLifecycleAndSigkillRespawn(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	wp := NewWorkerProcess(Config{
		WorkerBin: exe,
		ExtraArgs: []string{"-test.run=^TestHelperEchoProcess$"},
		ExtraEnv:  []string{"VERIFORK_SUPERVISOR_HELPER=1"},
	})

	ctx := context.Background()
	if err := wp.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	pid1 := wp.PID()
	if pid1 <= 0 || !wp.Alive() {
		t.Fatalf("expected live worker, pid=%d alive=%v", pid1, wp.Alive())
	}

	if _, err := wire.WriteFrame(wp.Conn(), wire.OpPing, wire.FlagNone, 42, []byte("hello")); err != nil {
		t.Fatalf("WriteFrame: %v", err)
	}
	resp, _, err := wire.ReadFrame(wp.Conn())
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if resp.Header.Opcode != wire.OpPong || resp.Header.RequestID != 42 || string(resp.Payload) != "hello" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Simulate abrupt SIGKILL crash + cold respawn.
	if err := wp.Respawn(ctx); err != nil {
		t.Fatalf("Respawn failed: %v", err)
	}
	if wp.RestartCount() != 1 || wp.PID() == pid1 || !wp.Alive() {
		t.Fatalf("expected fresh respawned PID; old=%d new=%d restarts=%d", pid1, wp.PID(), wp.RestartCount())
	}
	if _, err := wire.WriteFrame(wp.Conn(), wire.OpPing, wire.FlagNone, 99, []byte("recovered")); err != nil {
		t.Fatalf("WriteFrame after respawn: %v", err)
	}
	resp2, _, err := wire.ReadFrame(wp.Conn())
	if err != nil || resp2.Header.RequestID != 99 || string(resp2.Payload) != "recovered" {
		t.Fatalf("unexpected post-respawn response: %+v err=%v", resp2, err)
	}

	if err := wp.GracefulStop(2 * time.Second); err != nil {
		t.Fatalf("GracefulStop: %v", err)
	}
	if wp.Alive() {
		t.Fatalf("expected worker stopped")
	}
}
