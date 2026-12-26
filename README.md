# VeriFork

**C++20 · Go · Linux**

VeriFork runs named workflow steps in a supervised worker. Its latest tested variant lets overlapping requests for the same step share a decision and reuses canonical results for immutable snapshots.

## Measured results

Across five stores, **11,520 competing requests** produced 1,440 publications. All 3,600 cold receipt replays and 20 checkpoints matched. The worst phase p95 fell from 563.406 ms to 102.195 ms. All 20 phases met the 500 ms limit on the final build.

Each configuration ran once on the same WSL2 host. The tests cover trusted loopback clients and short writes. Full-disk failure, power loss and sustained multi-tenant capacity remain open.

## Verify the included evidence

Use CPython 3.12 from the repository root. This checks the file inventory and recorded results using the standard library. It makes no network requests and needs no GPU.

```sh
python -I -B -S verify.py
```

## Run the latest version

The measured Linux source is in [fast/project](fast/project/). Start with the [comparison guide](VERIFORK.md). The measured launcher enables `-coalesce-steps`. The repository retains both earlier versions and their original timing misses so the comparison can be repeated.

## Source and experiments

- [Latest measured source](fast/project/)
- [Three measured configurations](VERIFORK.md)
- [Snapshot implementation](fast/README.md)
- [Concurrent requests](candidate/README.md)
- [Recovery runbook](projects/VeriFork/docs/STORAGE.md)

See the [original service guide](projects/VeriFork/README.md) for the baseline, its dependencies and operating assumptions.
