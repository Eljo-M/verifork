# VeriFork · concurrent requests and crash recovery

Start with the [service guide](projects/VeriFork/README.md) and [operational constraints](projects/VeriFork/docs/OPERATIONS.md). The full archive contains the preserved service under projects/VeriFork and two measured variants under candidate/project and fast/project. The [candidate guide](candidate/README.md) covers the new code and race checks. No settings on a live service have changed.

## What the extended trial uncovered

The [original run](stress/README.md) met the correctness checks. Five independent histories reached 288 publications each. All 3,600 cold receipt replays matched. One phase exceeded the 500 ms limit for the 95th percentile of competing requests, at **563.406 ms**. A pooled percentile of 361.424 ms hid the problem. The original checker returns exit code 1 to preserve that result.

The [new path](candidate/project/controlplane/internal/api/coalescing.go) lets overlapping requests for the same validated step on the same supervisor share one decision. A new request arriving after completion must check the store again. A client disconnect cannot cancel a decision already underway. Different names remain separate. The option is disabled by default. Use it only in supervised mode with bounded admission for trusted clients. A burst of distinct names can still create many waiting requests.

See the [same-workload comparison](repeat/README.md) for the first two runs. Sharing requests alone lowered pooled p95 from 361.424 ms to 257.420 ms, but the final phase on store 5 still reached 551.552 ms. The first candidate checker preserves this missed limit and returns 1. Its checker verifies the five changed source files, exact input inventories, request identities, histories, receipt outputs and timing limits.

## Reducing repeated work on long histories

The [second variant](fast/README.md) adds reuse of a computed result on each immutable map root. Older versions previously sorted the same entries on each read. The [complete comparison](fast/trial/comparison.json) uses the original timing thresholds. The C++ regression test compared 2,013 results per implementation, including edits and simultaneous readers.

| Version | Elapsed | Overall p95 | Worst phase p95 | Replay p95 | Phases meeting all limits |
|---|---:|---:|---:|---:|---:|
| Original | 364.45 s | 361.424 ms | 563.406 ms | 37.394 ms | 19/20 |
| Shared decisions | 268.86 s | 257.420 ms | 551.552 ms | 45.199 ms | 19/20 |
| Shared decisions and immutable root reuse | 87.97 s | 68.510 ms | 102.195 ms | 3.616 ms | 20/20 |

**Use fast/project for the next local pilot.** The measured configuration enables shared decisions. The complete second variant passed all timing and correctness checks while preserving the original file fingerprints. Each configuration ran once on a shared machine. Build and test activity overlapped some phases. The results do not isolate the contribution of each change or predict production capacity.

## Did recovery change?

The [storage runbook](projects/VeriFork/docs/STORAGE.md) applies to both trials. I repeated the tests on both candidates with the new flag enabled. The four supervisor cases and 21 worker cases reproduced the original recovery outcomes exactly. At five clean record boundaries a replacement completed the step. For 15 partial records the service refused work until recovery from a separately selected cold backup. The last worker case permitted a complete write. Every worker case preserved all five final receipts.

The [new supervisor record](recovery/storage.json) and [new worker trace](recovery/wal.json) measure per-process file-size limits on WSL2 ext4. A complete storage outage, lost flushes and sudden power loss require their own drills. The candidate has no evidence of sustained throughput with unrelated names across many tenants. Keep an independent copy and a record of all acknowledged operations.

## Check a clean extraction

From the folder containing this file, use Python 3.12. These commands check recorded evidence and require no active service.

```text
python -I -B -S projects/VeriFork/check_release.py
python -I -B -S candidate/race.py --project projects/VeriFork
python -I -B -S fast/check.py
python -I -B -S fast/roots.py
python -I -B -S recovery/compare.py --fast
python -I -B -S recovery/compare.py
python -I -B -S stress/controls.py
python -I -B -S stress/controls.py --trial repeat/trial
python -I -B -S stress/controls.py --trial fast/trial
```

To repeat the storage experiments, use the Linux tools and permissions listed in the storage runbook. Choose a new output directory outside the archive. The runner builds from the supplied sources, uses only private temporary stores, starts its own loopback processes and applies the limits to its own processes.

```text
python3 -I -B -S recovery/compare.py --run ../new-storage-run
```

Keep both versions. For rollback, drain clients and stop the candidate, then verify a cold backup and reconcile the last receipts using the operational procedure. The option changes how callers wait. It makes no change to the journal format. Do not start two supervisors on the same history.
