# Storage failure and recovery

## Decide whether recovery is safe

1. Stop new work on an ambiguous response. Save the request ID, tenant, original receipts and last confirmed tick and WAL sequence independently. Check readiness separately from liveness. Drain clients, stop the daemon, confirm the worker has exited and preserve all four files together. Resolve the underlying storage issue first.
2. Work on a private isolated copy. If the supervisor can reconcile an intact history, verify its counters, journal and prior receipts against independent records. A refused operation can leave a pending decision. Do not truncate the journal, edit metadata, initialize the directory or run the worker on its own.
3. If preflight refuses the copy, quarantine it. Only consider a previously selected cold checkpoint if all acknowledged work is accounted for, its tenant and seed match and any uncertain external effects have been reconciled. A stale checkpoint can lose acknowledged work. If the outcome remains uncertain, keep admissions closed.
4. Follow the [cold restore procedure](OPERATIONS.md#cold-copy-and-recovery) on a fresh path using the independently saved digest. Verify prior history before sending a step. A missing ID can publish a new step, so never use a POST as a read-only lookup. When safe, resume the interrupted operation with its original ID. Stop on any receipt mismatch, unexpected publication or new refusal.

## Observed Linux behavior

Both drills used synthetic workflows, loopback, the normal Go 1.22.2 and C++20 build, and disposable WSL2 ext4 stores. The soft file-size limit applied to one test-owned process at a time. No system limit was changed. These runs exercise file-size failures. They do not simulate a full volume, failed fsync, power interruption or a general hardware fault.

**Supervisor decision writes.** The [supervisor trace](../evidence/storage.json) records limits of 0, 1, 32 and 127 bytes after one publication. All four writes returned 503. The prior journal and decision bytes survived with no temporary decision files left behind. Restoring the limit left readiness, state and writes at 503 while liveness returned 200. Ordinary cold reopen recovered tick 1. Eight requests per store for the interrupted ID produced one new receipt per store. The next reopen verified both receipts at tick 2 and WAL sequence 10.

**Worker journal writes.** The [worker trace](../evidence/wal.json) starts with a separately selected stopped backup containing three receipts at WAL sequence 15. Each trial used a new copy. The runner paused the verified child with a pidfd and checked its executable before setting its soft limit. The original 1,353-byte journal already exceeded the 1,024-byte superblock. The next step needed 451 additional bytes across five records. The offsets below are relative to the original journal end.

| Bytes allowed to append | Cases | Observed result |
| --- | ---: | --- |
| 0, 64, 145, 262, 395 | 5 | The first worker exited. One verified replacement completed the same ID and returned 200. |
| One byte into each header, midway through each payload, or one byte short of each checksum | 15 | The worker exited. The supervisor returned 503 without a replacement and preserved the exact short journal and pending decision. |
| 451 | 1 | The original worker completed the step and returned 200. The runner restored its soft limit. |

The five boundary cases preserved zero through four private records. Each had four committed steps at sequence 20 through 24 respectively. A higher sequence alone does not count publications.

In each short-record case, readiness, state and another write returned 503 while liveness returned 200. Both startup modes and backup refused an isolated replica of the suspect store. Each experiment had only three prior acknowledgments, no external effects and a known incomplete fourth step. A fresh restore from the selected backup verified those receipts, then eight competing retries of the fourth ID produced one publication. The archive and suspect bytes stayed unchanged. All 21 cases reopened at tick 4, continued to tick 5 and verified all five receipts on another reopen.

## Verify and repeat

The portable checker encodes the synthetic journal independently, including record checksums, and compares observed lengths, hashes, receipts, restart counters and recovery decisions. It checks the recorded observations without establishing what happened on another host.

```sh
python3 -I -B -S check_release.py
python3 -I -B -S test_storage_evidence.py
```

For new Linux trials, use the build prerequisites in the README, `findmnt`, Python support for `resource.prlimit`, and a local ext4, XFS or Btrfs temporary directory. Choose two unused output filenames outside the project. Each command rebuilds offline, verifies the run and writes a new report. Without `--run`, each script checks its bundled report.

```sh
python3 -I -B -S storage_drill.py --run ../supervisor-evidence.json
python3 -I -B -S wal_drill.py --run ../worker-evidence.json
```
