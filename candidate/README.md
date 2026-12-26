# VeriFork supervised request coalescing experiment

The measured source is in `project/`. The repeat missed the 500 ms p95 limit in one phase. Keep the baseline and its evidence separate. This candidate is for a trusted loopback pilot only.

From the package root, verify the source reconstruction and recorded test list without building. To recreate the measured tree, choose an unused destination outside the package. Linux users can run the last command with Go, Make, g++ and sanitizer runtimes installed locally.

```
python -I -B -S candidate/race.py --project projects/VeriFork
python -I -B -S candidate/prepare.py --project projects/VeriFork --out ../fresh-verifork
python3 -I -B -S candidate/race.py --project projects/VeriFork --run ../fresh-race.json
```

The recipe checks the pinned 50 baseline inputs, applies the CLI, server, supervised handler and integration launcher edits, adds `coalescing.go` and checks all 51 resulting input hashes. The loopback files and license are unchanged. The focused runner stages `coalescing_test.go` separately under `controlplane/internal/api/` in disposable Linux storage. It builds the instrumented worker and exercises eight tests five times each under Go's race detector. Recorded results cover overlap, distinct IDs, separate servers, request validation, cancellation, failure, close, worker restart accounting, default-off behavior and a damaged test journal during blocked response delivery. This is a focused run, separate from the baseline suite. The offline check verifies recorded contents and source hashes. Only a fresh run executes those tests.

Enable `-coalesce-steps` only with supervision. The CLI refuses it without a supervision mode. The Go field `ServerConfig.CoalesceSteps` has no effect on the standalone handler. Each server has one fixed tenant, credential and store. Bound authenticated clients and simultaneous IDs externally. There is no built-in cap on waiting requests or the flight map. Distinct IDs still serialize on the workflow lock.

After authentication and request validation, overlapping calls with the same decoded, case-sensitive ID share the active supervised operation. A canceled follower may leave. Owner cancellation does not abort a started decision. Completion evicts both successes and failures before unlocking and writing the reply. A subsequent attempt runs the usual supervised checks and receipt lookup. WAL, restart budget and cold backup procedures are unchanged.
