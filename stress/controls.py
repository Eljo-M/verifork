"""Corrupt disposable in-memory copies of a recorded trace and require detection."""
from copy import deepcopy
from pathlib import Path
import argparse
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import review


def controls(folder):
    spec = review.read(folder/"protocol.json")
    original = review.read(folder/"trace.json")
    summary = review.evaluate(spec,original)
    # Each mutation targets an observed invariant, never an on-disk record.
    failures = [
        ("contender count",lambda s:s["batches"][0]["us"].pop()),
        ("receipt",lambda s:s["batches"][0].update(receipt="0"*64)),
        ("publication",lambda s:s["batches"][1]["ready"].update(committed=3)),
        ("journal",lambda s:s["batches"][1]["ready"].update(lsn=11)),
        ("stale readiness",lambda s:s["pause"]["stopped"].update(tick=72)),
        ("worker switch",lambda s:s["pause"].update(same_pid=False)),
        ("paused write",lambda s:s["pause"].update(blocked=200)),
        ("pause mutation",lambda s:s["pause"]["after"].update({review.WAL:"0"*64})),
        ("checkpoint",lambda s:s.update(checkpoint="0"*64)),
        ("replay mutation",lambda s:s["reopen"]["after"].update({review.SB:"0"*64})),
        ("reverse order",lambda s:s["reopen"]["samples"].reverse()),
        ("missing replay",lambda s:s["reopen"]["samples"].pop()),
        ("restart",lambda s:s["reopen"]["final"].update(restarts=1)),
        ("invalid timing",lambda s:s["batches"][0]["us"].__setitem__(0,True)),
    ]
    for name,alter in failures:
        bad = deepcopy(original)
        alter(bad["trials"][0][0])
        try:
            review.evaluate(spec,bad)
        except ValueError:
            continue
        raise ValueError("accepted altered observation "+name)
    # Of 576 measurements, the 29th largest determines p95. The sixth
    # largest determines p99. The plan treats each exact limit as passing.
    for metric, affected in (("p95",29), ("p99",6), ("max",1)):
        limit = spec["plan"]["per_phase_post_limits_us"][metric]
        for delta in (0,1):
            changed = deepcopy(original)
            changed["elapsed_us"] += affected*(limit+1)
            values = [limit+delta]*affected + [1]*(576-affected)
            for i,row in enumerate(changed["trials"][0][0]["batches"]):
                row["us"] = values[8*i:8*i+8]
            result = review.evaluate(spec,changed)
            found = any(v["measurement"] == "store-1/phase-1/contested_us/"+metric
                        for v in result["violations"])
            review.need(found == bool(delta), "timing boundary")
    review.need(review.same(summary,review.evaluate(spec,original)), "changed source trace")
    return len(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, default=HERE/"trial")
    print("PASS.",controls(parser.parse_args().trial),"rejected mutations and six timing boundaries.")
