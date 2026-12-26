package api

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
)

const (
	leaseName   = "verifork.supervisor.lock"
	headName    = "verifork.supervisor.json"
	journalName = "verifork.wal"
	superName   = "verifork.sb"
)

var (
	errUncertain = errors.New("supervision refused ambiguous durable state")
	errExhausted = errors.New("supervised restart budget exhausted")
	errFull      = errors.New("supervised workflow size limit reached")
)

// One opt-in daemon, worker and private data directory per tenant. TokenSHA256
// is a digest of an independently supplied high-entropy local bearer token.
type Supervision struct {
	Mode          string // Legacy default, init, open or restore with an external checkpoint digest.
	Tenant        string
	TokenSHA256   string
	MaxRestarts   int
	ImportSHA256  string // Required only to enroll an existing trusted workflow.
	RestoreSHA256 string // Required only to open the exact selected cold backup.
}

type guard struct {
	dir, lease, journal, metadata, superblock *os.File
	d                                         decision
	stats                                     operatorStats
	// All fields below are accessed only while the owning Server holds s.mu.
	attempts      int
	workerStarts  uint64
	failure       error
	stop          chan struct{}
	probe         *workerProbe
	probeTimeouts uint64
}

func (g *guard) close() {
	for _, file := range []*os.File{g.metadata, g.superblock, g.journal, g.lease, g.dir} {
		if file != nil {
			_ = file.Close()
		}
	}
}

func regular(file *os.File) bool {
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || opened.Sys().(*syscall.Stat_t).Nlink != 1 {
		return false
	}
	current, err := os.Lstat(file.Name())
	return err == nil && os.SameFile(opened, current)
}

func privateDirectory(dir *os.File) bool {
	opened, err := dir.Stat()
	if err != nil || !opened.IsDir() || opened.Mode().Perm()&0077 != 0 {
		return false
	}
	current, err := os.Lstat(dir.Name())
	return err == nil && os.SameFile(opened, current)
}

func (g *guard) pin(name string, flags int) (*os.File, error) {
	file, err := os.OpenFile(filepath.Join(g.dir.Name(), name), flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	if !regular(file) {
		_ = file.Close()
		return nil, errUncertain
	}
	return file, nil
}

func readBounded(file *os.File, max int64) ([]byte, error) {
	st, err := file.Stat()
	if err != nil || st.Size() < 0 || st.Size() > max {
		return nil, errUncertain
	}
	data, err := io.ReadAll(io.NewSectionReader(file, 0, st.Size()+1))
	if err != nil || int64(len(data)) != st.Size() {
		return nil, errUncertain
	}
	return data, nil
}

func (d decision) encoded() []byte {
	raw, _ := json.Marshal(d)
	return []byte(digestOf(raw) + "\n" + string(raw) + "\n")
}

func (g *guard) checkFiles() error {
	if !privateDirectory(g.dir) || !regular(g.lease) || !regular(g.journal) {
		return errUncertain
	}
	if g.superblock != nil && !regular(g.superblock) {
		return errUncertain
	}
	if g.metadata != nil {
		if !regular(g.metadata) {
			return errUncertain
		}
		raw, err := readBounded(g.metadata, 4096)
		if err != nil || !bytes.Equal(raw, g.d.encoded()) {
			return errUncertain
		}
	} else if _, err := os.Lstat(filepath.Join(g.dir.Name(), headName)); !os.IsNotExist(err) {
		return errUncertain
	}
	return nil
}

func (g *guard) inspect() (boundary, bool, error) {
	if g.checkFiles() != nil {
		return boundary{}, false, errUncertain
	}
	raw, err := readBounded(g.journal, maxWorkflowBytes)
	if err != nil {
		return boundary{}, false, errUncertain
	}
	head, committed, err := g.d.classify(raw)
	if err != nil {
		return boundary{}, false, errUncertain
	}
	if g.superblock != nil {
		seal, err := g.readSeal()
		prior := seal.covers(g.d.Head) && (g.metadata == nil || seal.Hash == g.d.Head.StateHash)
		candidate := g.d.Pending != "" && head.LSN > g.d.Head.LSN && seal.covers(head)
		if err != nil || (!prior && !candidate) {
			return boundary{}, false, errUncertain
		}
	}
	return head, committed, nil
}

func (g *guard) readSeal() (walSeal, error) {
	raw, err := readBounded(g.superblock, 1024)
	if err != nil {
		return walSeal{}, errUncertain
	}
	return activeSeal(raw)
}

// A pending record must be durable before the first fork. A new committed or
// uncommitted boundary must be durable before returning or starting a retry.
func (g *guard) save(next decision) error {
	if g.checkFiles() != nil {
		return errUncertain
	}
	tmp, err := os.CreateTemp(g.dir.Name(), ".vf-pending-*")
	if err != nil {
		return errUncertain
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	data := next.encoded()
	if n, err := tmp.Write(data); err != nil || n != len(data) || tmp.Sync() != nil || tmp.Close() != nil {
		return errUncertain
	}
	if g.checkFiles() != nil || os.Rename(tmp.Name(), filepath.Join(g.dir.Name(), headName)) != nil || g.dir.Sync() != nil {
		return errUncertain
	}
	f, err := g.pin(headName, os.O_RDONLY)
	if err != nil {
		return errUncertain
	}
	if g.metadata != nil {
		_ = g.metadata.Close()
	}
	g.metadata = f
	g.d = next
	return g.checkFiles()
}

func openGuard(cfg ServerConfig) (*guard, error) {
	policy := cfg.Supervision
	if policy == (Supervision{}) {
		// Do not allow this daemon to accidentally downgrade an enrolled store.
		if cfg.WorkerBin != "" && cfg.DataDir != "" {
			for _, name := range []string{leaseName, headName} {
				if _, err := os.Lstat(filepath.Join(cfg.DataDir, name)); !os.IsNotExist(err) {
					return nil, errors.New("enrolled store requires supervision")
				}
			}
		}
		return nil, nil
	}
	key, e := hex.DecodeString(policy.TokenSHA256)
	restore := policy.Mode == "restore"
	if restore {
		if len(policy.RestoreSHA256) != 64 {
			return nil, errors.New("restore requires a lowercase checkpoint SHA-256 digest")
		}
		raw, err := hex.DecodeString(policy.RestoreSHA256)
		if err != nil || hex.EncodeToString(raw) != policy.RestoreSHA256 {
			return nil, errors.New("restore requires a lowercase checkpoint SHA-256 digest")
		}
	} else if policy.RestoreSHA256 != "" {
		return nil, errors.New("checkpoint digest requires restore mode")
	}
	if e != nil || len(key) != 32 || policy.TokenSHA256 != hex.EncodeToString(key) ||
		cfg.WorkerBin == "" || cfg.DataDir == "" || !validRequestID.MatchString(policy.Tenant) ||
		policy.MaxRestarts < 1 || policy.MaxRestarts > 8 || (policy.Mode != "init" && policy.Mode != "open" && !restore) ||
		(policy.Mode != "init" && policy.ImportSHA256 != "") {
		return nil, errors.New("invalid supervised worker configuration")
	}
	worker, err := exec.LookPath(cfg.WorkerBin)
	if err != nil {
		return nil, errors.New("supervised worker executable unavailable")
	}
	info, err := os.Stat(worker)
	if err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("supervised worker executable unavailable")
	}
	real, err := filepath.EvalSymlinks(cfg.DataDir)
	if err != nil || !filepath.IsAbs(cfg.DataDir) || cfg.DataDir != real {
		return nil, errors.New("need a private absolute data directory")
	}
	g := &guard{stop: make(chan struct{})}
	ok := false
	defer func() {
		if !ok {
			g.close()
		}
	}()
	g.dir, err = os.Open(cfg.DataDir)
	if err != nil || !privateDirectory(g.dir) {
		return nil, errors.New("data directory must be private")
	}
	init := policy.Mode == "init"
	flags := os.O_RDWR
	if init {
		flags |= os.O_CREATE | os.O_EXCL
		if _, err := os.Lstat(filepath.Join(cfg.DataDir, headName)); !os.IsNotExist(err) {
			return nil, errUncertain
		}
		if policy.ImportSHA256 == "" {
			for _, name := range []string{journalName, superName} {
				if _, err := os.Lstat(filepath.Join(cfg.DataDir, name)); !os.IsNotExist(err) {
					return nil, errors.New("existing store requires an explicit import digest")
				}
			}
		}
	}
	if err := syscall.Flock(int(g.dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, errors.New("native worker lease unavailable")
	}
	defer syscall.Flock(int(g.dir.Fd()), syscall.LOCK_UN)
	empty := init && policy.ImportSHA256 == ""
	if !empty {
		g.journal, err = g.pin(journalName, os.O_RDONLY)
		if err != nil {
			return nil, errUncertain
		}
		g.superblock, err = g.pin(superName, os.O_RDONLY)
		if err != nil {
			return nil, errUncertain
		}
	}
	if init {
		var raw []byte
		if !empty {
			raw, err = readBounded(g.journal, maxWorkflowBytes)
			if err != nil || len(raw) == 0 || digestOf(raw) != policy.ImportSHA256 {
				return nil, errUncertain
			}
		}
		head, err := importBoundary(raw, cfg.Seed)
		if err != nil {
			return nil, errUncertain
		}
		if !empty {
			seal, err := g.readSeal()
			if err != nil || !seal.covers(head) {
				return nil, errUncertain
			}
		}
		g.d = decision{Format: 1, Tenant: policy.Tenant, Seed: cfg.Seed, Head: head}
	} else {
		g.metadata, err = g.pin(headName, os.O_RDONLY)
		if err != nil {
			return nil, errUncertain
		}
		data, err := readBounded(g.metadata, 4096)
		if err != nil || len(data) < 66 || json.Unmarshal(data[65:], &g.d) != nil || !bytes.Equal(data, g.d.encoded()) ||
			g.d.Format != 1 || g.d.Seed != cfg.Seed || g.d.Tenant != policy.Tenant ||
			(g.d.Pending != "" && !validRequestID.MatchString(g.d.Pending)) {
			return nil, errUncertain
		}
	}
	// Hold a second lease across the entire lifetime of the daemon, including
	// the interval in which no worker holds the native directory lease.
	g.lease, err = g.pin(leaseName, flags)
	if err != nil || syscall.Flock(int(g.lease.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, errors.New("supervisor lease unavailable")
	}
	if empty {
		g.journal, err = g.pin(journalName, os.O_RDWR|os.O_CREATE|os.O_EXCL)
		if err != nil {
			return nil, errUncertain
		}
	}
	if _, _, err = g.inspect(); err != nil {
		return nil, fmt.Errorf("preflight: %w", err)
	}
	if restore {
		if err = g.verifySelection(policy.RestoreSHA256); err != nil {
			return nil, err
		}
	}
	ok = true
	return g, nil
}
