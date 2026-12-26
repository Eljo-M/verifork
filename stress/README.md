# VeriFork · extended contention and cold replay

**One latency limit failed.** In the fourth phase of store 1, the contested p95 reached **563.406 ms** against a 500 ms limit. The other 19 phases met every limit. The pooled p95 of 361.424 ms conceals the miss.

The run took 364.454185 seconds on WSL2 ext4 with Go 1.22.2 and G++ 13.3.0. All 11,520 contested requests returned the expected receipts for 1,440 publications. All 3,600 cold replays matched. Each store ended at tick 288 and journal sequence 1,440. All 20 pauses blocked a new write, kept liveness available and resumed the same worker. All 20 clean reopens preserved the journal and supervisor decision. No unplanned restarts were observed.

| Step range | Contested requests | Pooled p95, ms | Pooled p99, ms | Highest single-store p95, ms |
|---|---:|---:|---:|---:|
| 1–72 | 2,880 | 64.869 | 76.562 | 70.969 |
| 73–144 | 2,880 | 130.699 | 149.050 | 139.702 |
| 145–216 | 2,880 | 242.651 | 272.881 | 265.722 |
| 217–288 | 2,880 | 447.919 | 577.501 | **563.406** |

Contested p95 increased in every successive phase of each store. Across the five stores, the final phase had 6.9 times the first phase's pooled p95. This run does not isolate the cause. The slowest replay took 77.857 ms, the slowest cold start took 201.822 ms and the slowest resume took 3.875 ms.

## What this measures

This is a separate run of the existing normal build and loopback harness. The [recorded protocol](trial/protocol.json) keeps eight contenders and the original latency limits. It changes the workload to five sequential private stores, four phases per store and 72 named steps per phase. Each history can reach 288 steps, three times the earlier 96. Compilation and temporary-directory cleanup are outside the timed interval.

Each batch sends the same ID from eight clients released by a barrier. The harness requires eight HTTP 200 responses with identical expected receipt bytes. It checks tick, committed count and journal sequence after every batch. Each phase ends with a verified worker pause, a blocked write, same-process resume, a clean stop, locked inspection and a cold reopen. Replays run in reverse order over **all** saved IDs, including the earliest one. The original process harness checks bytes while the service runs. The portable checker verifies the saved receipt digests, counters, file inventories and checkpoint hashes.

The measurements apply to one WSL2 host, ephemeral loopback, synthetic workflows and temporary ext4 storage. A clean reopen does not test power loss. Longer histories, many simultaneous tenants and service operation over hours remain outside this run.

## Check the recorded evidence

Run from the release's `stress` directory with Python 3.10 or newer. These commands use the standard library. They start no processes other than Python.

```sh
python3 -I -B -S review.py --project ../projects/VeriFork
python3 -I -B -S controls.py
```

The first command reproduces **TIMING_LIMIT_EXCEEDED** and exits **1** for the recorded miss. Run the second separately. Its 14 rejected mutations and six timing boundary checks passed.

The [reviewer](review.py) checks the [trace](trial/trace.json) against the recorded protocol, driver, source inventory and [summary](trial/summary.json). It uses nearest-rank percentiles separately for each phase of each store. Contested and replay p95, p99 and maximum limits are 500, 1,000 and 2,000 ms. Readiness, resume and cold start limits are 475, 1,000 and 3,000 ms. The [controls](controls.py) mutate disposable in-memory copies.

## Run a fresh trial

Use a Linux host with the [project prerequisites](../projects/VeriFork/README.md), `findmnt` and a temporary directory on ext4. The [driver](long.py) builds offline from a copy of the inventoried inputs, launches test-owned processes on ephemeral loopback ports and removes the temporary stores after the trial. Choose a new output directory.

```sh
python3 -I -B -S long.py --run --project ../projects/VeriFork --out fresh
python3 -I -B -S review.py --project ../projects/VeriFork --trial fresh --record
python3 -I -B -S controls.py --trial fresh
```

The recorded and fresh timings will differ. This extension leaves the project's original plan, evidence and release inventory unchanged.
