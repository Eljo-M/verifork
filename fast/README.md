# Reusing the canonical result of an immutable map

The previous service still revisited each historical branch to obtain its state. Every visit to an unchanged map collected and sorted all key/value pairs. The second candidate reuses the exact result of that traversal when it sees the same immutable root again. The original canonical ordering, encoding and arithmetic remain unchanged.

The [header](project/engine/include/verifork/cow_hamt.hpp) adds a single atomic unsigned 64-bit value to each node. The [implementation](project/engine/src/core/cow_hamt.cpp) checks it on the root of a snapshot. New nodes start cold. A stored zero results in recomputation, including when the actual result is zero. Concurrent callers may calculate the same value twice. No pointer, publication flag or mutable data is synchronized through the cached value. This requires immutable nodes throughout their lifetime. Every path-copying edit yields a fresh root or returns the unchanged node. There is no reuse by request ID or comparison of partial map contents.

## Verify from the release root

```text
python -I -B -S fast/check.py
python -I -B -S fast/roots.py
python -I -B -S recovery/compare.py --fast
python -I -B -S stress/controls.py --trial fast/trial
```

The [differential test](test_roots.cpp) compiled the two C++ implementations separately on Linux. In two runs each, the 2,013 results per run agreed. Coverage includes 1,757 retained snapshots, equivalent maps constructed in reverse order, edits after an earlier computation and eight simultaneous readers. The [record](roots.json) identifies the compared sources. The [service comparison](trial/comparison.json) uses the original timing limits and every published and replayed receipt.

The [second source tree](project/) includes both changes. The server still requires explicit `-coalesce-steps` to share overlapping submissions, and the measured test launcher supplies that option. The snapshot change applies within this second build. The first candidate’s Go race tests cover the request-sharing layer. The C++ differential checks exercise the new logic separately.

## Rebuild or measure again

Use a disposable copy with the Linux prerequisites in the [baseline guide](../projects/VeriFork/README.md). Choose new paths. The example creates a second source copy, runs the extended workload on the included measured tree and recomputes every check. Keep new evidence outside the frozen release or in a separate working copy.

```text
python3 -I -B -S fast/prepare.py --out ../new-source
python3 -I -B -S stress/long.py --run --project fast/project --out fast/new-run
python3 -I -B -S fast/check.py --record --trial fast/new-run
python3 -I -B -S recovery/compare.py --fast --run ../new-fault-run
```

Cost includes one atomic field per node. The experiment does not quantify production memory impact. Each new map still incurs its first traversal, and the worker still walks historical branches. Keep the earlier build for comparison. Run independent long-duration capacity tests on representative data before deployment.
