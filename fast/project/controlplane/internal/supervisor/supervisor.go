package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Config controls how WorkerProcess spawns and supervises the compiled C++20 verifork_worker.
type Config struct {
	WorkerBin      string
	DataDir        string
	Seed           uint64
	ExtraArgs      []string
	ExtraEnv       []string
	StartupTimeout time.Duration
}

// WorkerProcess supervises an out-of-process C++20 worker connected over an anonymous
// AF_UNIX socketpair (child fd 3), allowing simultaneous Go -race + C++20 ASan/UBSan
// and real SIGKILL crash-restart testing.
type WorkerProcess struct {
	cfg Config

	mu          sync.Mutex
	cmd         *exec.Cmd
	parentFile  *os.File
	alive       bool
	restarts    uint64
	lastExitErr error
	waitDone    chan struct{}
}

func NewWorkerProcess(cfg Config) *WorkerProcess {
	if cfg.StartupTimeout <= 0 {
		cfg.StartupTimeout = 5 * time.Second
	}
	return &WorkerProcess{cfg: cfg}
}

func (w *WorkerProcess) Start(ctx context.Context) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.alive {
		return errors.New("supervisor: worker already running")
	}
	return w.startLocked(ctx)
}

func (w *WorkerProcess) startLocked(ctx context.Context) error {
	if w.cfg.WorkerBin == "" {
		return errors.New("supervisor: WorkerBin is required")
	}
	// Only ExtraFiles[0] may survive exec. Holding the parent endpoint in the
	// child would keep the worker and its data-directory lease alive on daemon exit.
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("supervisor: socketpair: %w", err)
	}
	if err := syscall.SetNonblock(fds[0], true); err != nil {
		_ = syscall.Close(fds[0])
		_ = syscall.Close(fds[1])
		return fmt.Errorf("supervisor: setnonblock: %w", err)
	}
	parentFile := os.NewFile(uintptr(fds[0]), "verifork-ipc-parent")
	childFile := os.NewFile(uintptr(fds[1]), "verifork-ipc-child")

	args := make([]string, 0, len(w.cfg.ExtraArgs)+4)
	if len(w.cfg.ExtraArgs) > 0 {
		args = append(args, w.cfg.ExtraArgs...)
	} else {
		args = append(args, "--fd", "3")
		if w.cfg.Seed != 0 {
			args = append(args, "--seed", strconv.FormatUint(w.cfg.Seed, 10))
		}
		if w.cfg.DataDir != "" {
			args = append(args, "--data-dir", w.cfg.DataDir)
		}
	}

	cmd := exec.CommandContext(ctx, w.cfg.WorkerBin, args...)
	cmd.ExtraFiles = []*os.File{childFile}
	if len(w.cfg.ExtraEnv) > 0 {
		cmd.Env = append(os.Environ(), w.cfg.ExtraEnv...)
	}
	cmd.Stderr = os.Stderr

	if err := cmd.Start(); err != nil {
		_ = parentFile.Close()
		_ = childFile.Close()
		return fmt.Errorf("supervisor: start %s: %w", w.cfg.WorkerBin, err)
	}
	// Close child end in parent so EOF triggers immediately when child exits or is killed.
	_ = childFile.Close()

	waitDone := make(chan struct{})
	w.cmd = cmd
	w.parentFile = parentFile
	w.alive = true
	w.waitDone = waitDone

	go func(c *exec.Cmd, done chan struct{}) {
		waitErr := c.Wait()
		w.mu.Lock()
		if w.cmd == c {
			w.alive = false
			w.lastExitErr = waitErr
		}
		w.mu.Unlock()
		close(done)
	}(cmd, waitDone)

	return nil
}

func (w *WorkerProcess) Conn() *os.File {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.parentFile
}

func (w *WorkerProcess) PID() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cmd == nil || w.cmd.Process == nil {
		return 0
	}
	return w.cmd.Process.Pid
}

func (w *WorkerProcess) Alive() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.alive
}

// TryStatus takes a consistent process sample without waiting for a launch
// or exit path. An unavailable lock means the current status is unknown.
func (w *WorkerProcess) TryStatus() (alive bool, pid int, known bool) {
	if !w.mu.TryLock() {
		return false, 0, false
	}
	defer w.mu.Unlock()
	if !w.alive || w.cmd == nil || w.cmd.Process == nil {
		return false, 0, true
	}
	return true, w.cmd.Process.Pid, true
}

func (w *WorkerProcess) RestartCount() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.restarts
}

func (w *WorkerProcess) LastExitErr() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lastExitErr
}

// KillHard sends SIGKILL to simulate abrupt power loss / OOM kill without flushing volatile state.
func (w *WorkerProcess) KillHard() error {
	w.mu.Lock()
	cmd := w.cmd
	pf := w.parentFile
	done := w.waitDone
	w.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if pf != nil {
		_ = pf.Close()
	}
	if done != nil {
		<-done
	}
	return nil
}

// GracefulStop sends SIGTERM, waiting up to timeout before falling back to SIGKILL.
func (w *WorkerProcess) GracefulStop(timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	w.mu.Lock()
	cmd := w.cmd
	pf := w.parentFile
	done := w.waitDone
	w.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(timeout):
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
	}
	if pf != nil {
		_ = pf.Close()
	}
	return nil
}

// Respawn kills any running worker and restarts a fresh process against the same DataDir.
func (w *WorkerProcess) Respawn(ctx context.Context) error {
	_ = w.KillHard()
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.startLocked(ctx); err != nil {
		return err
	}
	w.restarts++
	return nil
}

// Done belongs to one process generation and closes after Wait has reaped it.
// Callers must fetch a new channel after each successful Respawn.
func (w *WorkerProcess) Done() <-chan struct{} {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.waitDone
}
