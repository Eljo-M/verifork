# VeriFork

**Local v2 workflow engine · C++20 worker and Go supervisor**

The new supervised `restore` mode checks a selected cold backup before launching a worker. It binds the supervisor decision, journal and superblock to one independently saved digest. An otherwise valid older workflow can still open with `open`. A stale copy cannot satisfy a different selected digest.

This is a source candidate for the local v2 derivative. It contains the engine and control plane. No dashboard, public endpoint or hosted service is bundled. No release has been published.

## Try it locally

Inspect the source inventory and recorded results using only the Python standard library.

```sh
python3 -I -B -S check_release.py
```

The Linux build requires Go with cgo and race support, GNU Make and GCC/G++ with C++20 support. The Go module declares 1.19. The full test also uses AddressSanitizer, UndefinedBehaviorSanitizer, Python 3.10 or later, procfs, pidfds and loopback. Use a local filesystem with advisory locks, renameat2 and fsync. See the [tested versions](evidence/summary.json). No dependency downloads are required.

```sh
make build
make demo
make test
```

- `make build` produces `build/veriforkd` and `build/verifork_worker`. Set `OUT=/absolute/path` for another build directory.
- `make demo` starts real processes on ephemeral loopback ports with generated credentials and synthetic workflows. It pauses, resumes and terminates only test-owned children. It verifies the receipts after restart and cleans up the temporary stores.
- `make test` rebuilds normal and instrumented versions from scratch. It compares the process trials and runs vet and all shipped Go race tests using the compiled worker.

To retain evidence, name a new sibling directory. Add `--go /absolute/path/to/go` when the desired compiler is outside PATH.

```sh
python3 -I -B -S tools/replay.py --run --out ../verifork-replay
python3 -I -B -S check_release.py --replay ../verifork-replay
```

## Review the change

The [Go 1.27.5](evidence/summary.json) and [Go 1.22.2](evidence/go122/summary.json) replays used the same source inventory and returned matching test lists and process outcomes. Each exercised 44 Go tests and 31 subtests. Three restore tests ran five additional times each. The process trial recovered two prior receipts. Sixteen competing requests for one new step produced one additional root publication. Cold reopen showed tick 3 and WAL sequence 15.

Three further [local loopback trials](docs/LOOPBACK.md) on Go 1.22.2 exercised 6,912 competing requests for 864 named steps across nine disposable stores. All 1,296 cold replays returned their original receipts. The trials covered 18 worker pauses and 18 cold reopens. Each trial lasted less than 28 seconds, excluding the build. Longer runs and larger histories remain untested here.

The [storage drills](docs/STORAGE.md) limited writes on four disposable supervisors and 21 workers. Five worker failures left only whole records and recovered automatically. Fifteen incomplete records blocked admission and required a separate recovery path. The final worker control allowed a complete step. This distinction matters when a write returns HTTP 503.

The read-only release check verifies both Go replays, all three loopback traces and both storage reports. The following commands print pooled measurements and exercise 12 loopback and 18 storage negative controls in memory.

```sh
python3 -I -B -S verify_loopback.py
python3 -I -B -S test_loopback_evidence.py
python3 -I -B -S test_storage_evidence.py
```

| Path | Purpose |
| --- | --- |
| [engine](engine) | Native worker, immutable branch state and local write-ahead log |
| [controlplane/cmd/veriforkd](controlplane/cmd/veriforkd) | Service configuration and local listener |
| [controlplane/internal/api](controlplane/internal/api) | Named steps, bounded readiness, recovery and restore preflight |
| [tools/backup.py](tools/backup.py) | Locked inspection and copy of a stopped workflow |
| [tests/integration.py](tests/integration.py) | Process failures, contention, backup and receipt replay |
| [Release and recovery](docs/OPERATIONS.md) | Startup, acceptance, recovery and rollback |
| [Origin](docs/source.json) | Source digests and scope of the inherited tests |

This candidate retains the v20 supervised pilot and its bounded readiness tests. Seven additional standalone Go test files were recovered from the local comparison sources. Two older test files relying on legacy binaries and specialized fixtures were excluded. The current build tests its own release tree. The earlier multi-version matrix is a separate historical result.

[MIT license and original attribution](LICENSE)
