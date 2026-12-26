# Operating a supervised workflow

## Local startup

Use one private local Linux directory per tenant. Provision a high-entropy local bearer credential outside the project. Supply its lowercase SHA-256 digest through `VERIFORK_TOKEN_SHA256`. Keep the credential and the independently recorded backup digest separate. Use a clean environment. The process tests generate their own temporary credentials.

After `make build`, set `STORE` to a new, absolute physical directory path and use a numeric loopback listener. The following configuration fixes the example tenant, seed and maximum two replacement attempts per daemon lifetime.

```sh
mkdir -m 700 "$STORE"
./build/veriforkd -addr 127.0.0.1:8090 -worker-bin "$PWD/build/verifork_worker" \
  -supervision init -data-dir "$STORE" -seed 28103 -tenant studio -restart-budget 2 -web-dir ""
```

Initialization starts the daemon. For ordinary restarts select `-supervision open` with the same directory, seed and tenant. Requests require the enrolled bearer credential and matching `X-Verifork-Tenant` header. A named step is a POST to `/api/v1/supervised-step` with an action and an immutable request ID.

```json
{"action":"step","request_id":"revision-7"}
```

Retain the original ID, tenant, tick and receipt. A transport failure or HTTP 503 during a write leaves the outcome uncertain. Reconcile before continuing and use the same ID to recover the result. A new ID could publish another step.

| Observation | Decision |
| --- | --- |
| GET /livez returns 200 | The daemon runs. Check readiness separately. |
| GET /readyz returns 200 | Verify the tick, committed count and WAL sequence against the expected workflow. |
| GET /readyz returns 503 | Pause new work. A busy process may have unknown worker status. Check outstanding operations and the last verified recovery. |
| Restart budget exhausted or history ambiguous | Keep the store out of service. Preserve its complete bytes. Never reset or initialize an existing store to resume. |

The total readiness budget is 350 ms on the three supervised health aliases. Scheduled execution and loopback tests allow 125 ms of tolerance. This target excludes mutation latency, transport queues, arbitrary filesystem calls and shutdown. Unknown worker process status can be null. One outstanding read-only ping or inspection can remain until its I/O finishes or the connection closes.

## Cold copy and recovery

1. Stop admissions and settle named steps. Drain clients, stop the daemon with SIGTERM and confirm that the worker exited. Keep the final tenant, seed, receipt, tick, sequence and selected release record separately.
2. Copy to a new path beneath a trusted parent. The tool acquires both directory and supervisor leases and rejects live or unsettled stores.

```sh
python3 -I -B -S tools/backup.py "$STORE" --copy-to "$BACKUP"
```

The required set is `verifork.supervisor.json`, `verifork.wal`, `verifork.sb` and an empty `verifork.supervisor.lock`. The fingerprint is SHA-256 of four newline-terminated ASCII lines. The first line is `verifork-cold-v1`, followed by the lowercase hashes of metadata, journal and superblock in that order. Save the printed `sha256` independently. The daemon validates the seal and history before admitting work. A backup digest alone cannot certify the state or show which backup is newest.

3. Keep the suspect store untouched. Set `EXPECTED` from the independently approved record. Restore to a fresh working directory. Never run the service on the backup copy.

```sh
python3 -I -B -S tools/backup.py "$BACKUP" --expect "$EXPECTED" --copy-to "$RESTORED"
./build/veriforkd -addr 127.0.0.1:8090 -worker-bin "$PWD/build/verifork_worker" \
  -supervision restore -restore-sha256 "$EXPECTED" -data-dir "$RESTORED" \
  -seed 28103 -tenant studio -restart-budget 2 -web-dir ""
```

4. Compare readiness, tenant, saved receipts, tick and WAL sequence before reopening traffic. Repeating a committed ID must return the same receipt and leave journal bytes unchanged. Only after approval resume with `open` on the current working store. A previous backup digest becomes stale with further progress.
5. Pending decisions do not qualify for selected cold restore. Preserve the entire original and investigate on an isolated, independently trusted copy with ordinary supervised reconciliation. Do not delete the pending record or promote a partial branch. If ownership, history or previous acknowledgments cannot be established, stop.

## Storage failure

If a write returns an ambiguous outcome, freeze admissions and preserve the full store. A valid earlier journal prefix alone cannot establish the last acknowledged step. Follow the [storage recovery decision procedure](STORAGE.md) before considering a cold restore. Never truncate a short record or erase a pending decision by hand.

## Release gate and rollback

Require the read-only manifest check, independent Linux builds, vet and race tests, matching normal and instrumented process outcomes, and an isolated recovery drill. A failed comparison, uncertain application history, missing file, pending decision or exhausted budget blocks admission. A copy interruption may leave a private staging directory or an uncertain published name. Verify published bytes against the independent record. Never promote staging files.

To revert code, stop both processes and preserve the current store. Exercise the old matching daemon and worker together on another verified copy. Confirm unchanged replay and sequence before switching. Older binaries may lack restore mode. Check the digest externally. Do not discard newer acknowledged publications by restoring a stale historical backup. No cross-version downgrade has been certified.

The pilot assumes trusted local ownership and cooperative locks. It retains the 32 MiB journal limit. Its evidence covers synthetic data, process failure and [brief contention and recovery trials](LOOPBACK.md). It does not establish power-loss durability, multi-host operation, external side effects or sustained throughput.
