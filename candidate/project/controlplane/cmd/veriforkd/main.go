package main

import (
	"context"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Eljo-M/verifork/controlplane/internal/api"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "HTTP listen address")
	webDir := flag.String("web-dir", "../web", "Directory containing index.html")
	workerBin := flag.String("worker-bin", "", "Path to compiled C++20 verifork_worker binary")
	dataDir := flag.String("data-dir", "", "WAL data directory for C++20 worker")
	seed := flag.Uint64("seed", 0x56464B3120261211, "Deterministic 64-bit simulation seed")
	mode := flag.String("supervision", "", "init, open or restore a supervised workflow")
	tenant := flag.String("tenant", "", "fixed tenant for the private workflow")
	limit := flag.Int("restart-budget", 0, "maximum supervised restart attempts for the daemon lifetime, 1 to 8")
	prior := flag.String("import-wal-sha256", "", "expected WAL digest for one-time enrollment of a trusted existing workflow")
	restore := flag.String("restore-sha256", "", "checkpoint digest required for supervised restore")
	coalesce := flag.Bool("coalesce-steps", false, "share overlapping authenticated supervised requests for the same step ID")
	flag.Parse()
	if *coalesce && *mode == "" {
		log.Fatal("coalescing requires supervision")
	}

	policy := api.Supervision{Mode: *mode, Tenant: *tenant, MaxRestarts: *limit, ImportSHA256: *prior, RestoreSHA256: *restore}
	if *mode != "" {
		host, _, err := net.SplitHostPort(*addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			log.Fatal("supervision requires a numeric loopback address")
		}
		policy.TokenSHA256 = os.Getenv("VERIFORK_TOKEN_SHA256")
	}

	// Reserve the local endpoint before initializing storage or spawning a worker.
	// No requests are served until the verified server has been constructed.
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("veriforkd listen failed: %v", err)
	}
	defer listener.Close()
	srv, err := api.NewServer(api.ServerConfig{
		Supervision: policy,
		CoalesceSteps: *coalesce,
		WebDir:      *webDir,
		WorkerBin:   *workerBin,
		DataDir:     *dataDir,
		Seed:        *seed,
	})
	if err != nil {
		_ = listener.Close()
		log.Fatalf("veriforkd init failed: %v", err)
	}
	defer srv.Close()

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("veriforkd listening on http://%s (worker=%q)", listener.Addr(), *workerBin)
		if err := httpSrv.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-sigCh
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}
