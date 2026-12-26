# Loopback contention and recovery

Three offline rebuilds passed every phase of the [test plan](../loopback_plan.json) on one WSL2 host with ext4 storage, Go 1.22.2, G++ 13.3.0 and Python 3.12.3. The trials took 78.306 seconds in total, excluding compilation. The table reports client elapsed times in milliseconds.

| Trial | Seconds | Contested p95 | Contested p99 | Contested max | Replay p95 | Readiness max |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [1](../evidence/loopback/run1/summary.json) | 26.695 | 147.774 | 210.689 | 244.589 | 6.995 | 379.311 |
| [2](../evidence/loopback/run2/summary.json) | 27.313 | 100.613 | 115.427 | 139.366 | 6.949 | 378.966 |
| [3](../evidence/loopback/run3/summary.json) | 24.298 | 79.875 | 89.116 | 102.978 | 6.427 | 379.436 |
| Pooled samples | 78.306 | 98.395 | 183.745 | 244.589 | 6.822 | 379.436 |

## What passed

- Each trial used three fresh stores in sequence. Eight clients met at a barrier before each named step. All eight had to return HTTP 200 and identical receipt bytes with the expected tenant, ID, tick and branch. Every batch ended in a readiness check. Across 6,912 contested POSTs the worker published 864 steps. Each store finished at tick 96 with 96 committed branches and WAL sequence 480.
- At ticks 48 and 96, the test paused only its own worker after checking its parent and opening a pidfd. All 18 pauses produced a readiness timeout without stale workflow fields. A new write returned 503 while liveness returned 200. Each worker resumed with its original PID, one timeout and zero restart attempts. All four store files stayed byte-identical during these checks.
- Each pause was followed by a clean stop, locked cold inspection and reopen. Every prior ID was submitted once in reverse order. All 1,296 replay receipts matched byte for byte, and no replay changed storage. The slowest cold start through readiness took 39.009 ms. The slowest resume through readiness took 2.380 ms.

## Acceptance and interpretation

The runner records the plan, runner and input inventory hashes before building. For each of 18 phases separately, contested requests and replay requests must each meet nearest-rank p95 ≤ 500 ms, p99 ≤ 1,000 ms and maximum ≤ 2,000 ms. The highest contested phase p95 was 217.019 ms. Maximum allowed elapsed times were 475 ms for recorded readiness probes, 3,000 ms for cold starts and 1,000 ms for resumes. Any failed request expectation or state mismatch stops the run. These are local regression limits. The 475 ms limit allows 125 ms for scheduling and transport around the daemon's 350 ms budget.

Each POST measurement starts after the client barrier where applicable and includes a fresh loopback connection and reading the complete response. The test sends the next batch after the prior batch and readiness check complete. Cold replay is sequential. There is no warmup exclusion. The traces preserve timings, checked batch receipt hashes, per-replay hashes, readiness counters and storage digests. The runner checks duplicate bytes before reducing each batch to one digest. Independent verification checks the recorded observations and cannot attest to host identity.

An initial diagnostic run failed the checker because it used a live superblock digest for the stopped checkpoint. The [worker](../engine/src/worker/worker_main.cpp) flushes on clean shutdown, which can advance the [superblock generation](../engine/src/core/wal.cpp). The corrected runner captures the stopped files before calculating the cold digest and requires unchanged journal and supervisor bytes across shutdown and reopen. The three trials above used this correction and the original plan. The diagnostic run is excluded.

The measurements cover short synthetic histories on one host under varying load. They do not establish production latency, continuous capacity, performance near the 32 MiB journal limit, power-loss behavior or reliability over hours.

## Reproduce

Use the Linux prerequisites in the [README](../README.md), plus `findmnt` and a private temporary directory on ext4, XFS or Btrfs. Set `TMPDIR` if the system default is memory-backed. Supply an unused output path outside the project. The command rebuilds in a temporary directory, binds ephemeral loopback ports and runs one three-store trial with temporary credentials. Repeat with separate output paths for additional trials.

```sh
python3 -I -B -S loopback.py --run --out ../verifork-trial
python3 -I -B -S verify_loopback.py ../verifork-trial
```

The second command is portable and read-only. A run without a matching summary has not passed. Keep failed output separate for investigation.
