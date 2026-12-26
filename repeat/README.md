# VeriFork · shared decisions for overlapping step requests

**Both configurations missed the 500 ms contested p95 limit once.** The candidate's miss occurred in store 5 at steps 217–288. Its pooled contested p95 was lower, while its pooled replay p95 was higher. The candidate has yet to meet all latency limits on the extended workload.

| Measured result | Original | Candidate |
|---|---:|---:|
| Service time excluding build | 364.454185 s | 268.863518 s |
| Contested p95 over 11,520 requests | 361.424 ms | 257.420 ms |
| Replay p95 over 3,600 requests | 37.394 ms | 45.199 ms |
| Worst contested phase p95 | 563.406 ms | 551.552 ms |
| Phases meeting every limit | 19 of 20 | 19 of 20 |

The two traces have identical receipt digests for all 1,440 publications and all 3,600 replays. At each of the 20 clean stops, the journal, supervisor decision, superblock and checkpoint digests also match. The [candidate summary](trial/summary.json) retains every phase and the timing failure.

## What changed

The [candidate](../candidate/project/controlplane/internal/api/coalescing.go) lets overlapping authenticated requests on one supervisor for the same named step share the active operation. The option defaults to off. The [test launcher](../candidate/project/tests/integration.py) adds only `-coalesce-steps` to the original service command. The [checker](check.py) pins all four changed or added Go files and the launcher, verifies the complete 51-file input inventory and confirms the original [workload driver](../stress/long.py) and plan are unchanged.

The two runs used separate disposable stores. Each processed five histories of 288 named steps, with eight concurrent clients per step. Each history paused and resumed the worker and reopened the store after steps 72, 144, 216 and 288. Each reopen submitted every prior ID in reverse order. The limits apply separately to each of the 20 phases and separately to contested and replayed requests. The contested and replay p95, p99 and maximum limits are 500, 1,000 and 2,000 ms.

This is one sequential run per configuration on one WSL2 host. Host load and run order were uncontrolled. The workload favors overlapping requests for a single ID. It does not measure parallelism across different IDs, sustained multi-tenant traffic or crash safety. No release or default configuration changed.

## Verify from the release root

Both commands use the Python standard library and launch no services.

```sh
python3 -I -B -S repeat/check.py
python3 -I -B -S stress/controls.py --trial repeat/trial
```

The first command verifies the [original miss](../stress/README.md) and the [candidate trace](trial/trace.json) using the same [reviewer](../stress/review.py). It independently recomputes nearest-rank percentiles by cumulative counts, checks both receipt sequences and compares settled storage digests. It prints the [comparison](trial/comparison.json) and exits **1** for the recorded candidate timing miss. Run the second command separately. All 14 altered observations and six timing boundaries passed their checks.

## Repeat locally

Use the [Linux prerequisites](../projects/VeriFork/README.md), `findmnt`, private ext4 temporary storage and an unused trial directory under `repeat`. This command builds the candidate from an isolated source copy and runs ephemeral loopback services. The original evidence is retained.

```sh
python3 -I -B -S repeat/check.py --run --trial repeat/fresh
python3 -I -B -S repeat/check.py --trial repeat/fresh
python3 -I -B -S stress/controls.py --trial repeat/fresh
```
