"""Read-only evidence check for the extended VeriFork shape. No Linux tools required."""
from collections import defaultdict
from datetime import datetime
from hashlib import sha256
from pathlib import Path
import argparse
import json
import re
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import long as runner

META = "verifork.supervisor.json"
WAL = "verifork.wal"
SB = "verifork.sb"
LOCK = "verifork.supervisor.lock"
BASE_PLAN = "f7437865b8b00915ae44e5dd328f1792ce80e3a41c6f43a1f12832dd2e3d93d4"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_bytes())


def same(x,y):
    return json.dumps(x, sort_keys=True, allow_nan=False) == json.dumps(y, sort_keys=True, allow_nan=False)


def timed(t):
    need(type(t) is int and t > 0, "invalid microseconds")
    return t


def stats(samples):
    xs = sorted(timed(t) for t in samples)
    n = len(xs)
    return {"n": n, **{f"p{k}":xs[(k*n-1)//100] for k in (50,95,99)}, "max":xs[-1]}


def inventory(files):
    need(set(files) == {META, WAL, SB, LOCK}, "store files")
    need(all(re.fullmatch("[0-9a-f]{64}", d) for d in files.values()), "store digest")
    need(files[LOCK] == sha256(b"").hexdigest(), "lock digest")


def receipt(store,tick):
    body = {"tenant":"studio", "receipt":{"request_id":f"store-{store}-step-{tick}",
                                         "tick":tick, "branch_id":tick+1}}
    return sha256((json.dumps(body, separators=(",",":"))+"\n").encode()).hexdigest()


def evaluate(spec, trace):
    plan = spec["plan"]
    need([plan[k] for k in ("stores","phases","steps_per_phase","contenders")] == [5,4,72,8],
         "extended shape")
    versions = trace["versions"]
    need(versions["filesystem"] == "ext4" and "linux/" in versions["go"], "environment")
    need(datetime.fromisoformat(trace["started_utc"]).utcoffset().total_seconds() == 0, "UTC")
    need(len(trace["trials"]) == plan["stores"], "store count")
    probes, stopped, starts, resumed, calls, replays = [], [], [], [], [], []
    phases, violations, histories = [], [], defaultdict(list)
    sequential_floor = 0

    def limit(label, value, bound):
        if timed(value) > bound:
            violations.append({"measurement":label, "observed_us":value, "limit_us":bound})

    def probe(event, tick, timeouts=0, paused=False):
        t = timed(event["us"])
        expected = dict(http=503 if paused else 200, us=t, tick=None if paused else tick,
                        committed=None if paused else tick, lsn=None if paused else 5*tick,
                        timeouts=timeouts, restarts=0)
        need(same(event,expected), "readiness or publication mismatch")
        probes.append(t)
        if paused:
            stopped.append(t)
        limit(f"{label}/readiness",t,plan["ready_max_us"])

    for store, stages in enumerate(trace["trials"],1):
        need(len(stages) == plan["phases"], "phase count")
        tick = 0
        previous = None
        for i, stage in enumerate(stages,1):
            label = f"store-{store}/phase-{i}"
            need(len(stage["batches"]) == plan["steps_per_phase"], "batch count")
            current = []
            for batch in stage["batches"]:
                tick += 1
                need(len(batch["us"]) == plan["contenders"], "missing contender")
                need(batch["receipt"] == receipt(store,tick), "contested receipt")
                probe(batch["ready"],tick)
                current.extend(batch["us"])
                sequential_floor += max(batch["us"]) + batch["ready"]["us"]
            calls.extend(current)
            histories[tick].extend(current)
            pause = stage["pause"]
            probe(pause["stopped"],tick,1,True)
            probe(pause["resumed"],tick,1)
            need(pause["same_pid"] is True and pause["live"] == 200 and pause["blocked"] == 503,
                 "pause response")
            limit(f"{label}/resume",pause["resume_us"],plan["resume_max_us"])
            resumed.append(pause["resume_us"])
            settled, reopen = stage["settled"], stage["reopen"]
            for event in (pause,reopen):
                inventory(event["before"])
                need(event["before"] == event["after"], "unexpected store mutation")
            inventory(settled)
            need(all(pause["before"][k] == settled[k] == reopen["before"][k]
                     for k in (WAL,META,LOCK)), "cold history mismatch")
            need(settled[WAL] != previous, "no journal progress")
            previous = settled[WAL]
            checkpoint = "\n".join(["verifork-cold-v1",settled[META],settled[WAL],settled[SB],""])
            need(sha256(checkpoint.encode()).hexdigest() == stage["checkpoint"], "cold digest")
            probe(reopen["initial"],tick)
            probe(reopen["final"],tick)
            limit(f"{label}/startup",reopen["startup_us"],plan["cold_start_max_us"])
            starts.append(reopen["startup_us"])
            need(len(reopen["samples"]) == tick, "incomplete replay")
            cold = []
            for j,(us,digest) in enumerate(reopen["samples"]):
                need(digest == receipt(store,tick-j), "replay receipt or order")
                cold.append(timed(us))
            replays.extend(cold)
            sequential_floor += pause["stopped"]["us"] + reopen["final"]["us"]
            row = dict(store=store, phase=i, tick=tick, contested_us=stats(current), replay_us=stats(cold))
            for kind in ("contested_us","replay_us"):
                for k,bound in plan["per_phase_post_limits_us"].items():
                    limit(f"{label}/{kind}/{k}",row[kind][k],bound)
            phases.append(row)
    elapsed = timed(trace["elapsed_us"])
    sequential_floor += sum(replays)+sum(starts)+sum(resumed)
    need(elapsed >= sequential_floor, "elapsed shorter than sequential work")
    return dict(status="PASS" if not violations else "TIMING_LIMIT_EXCEEDED", violations=violations,
                started_utc=trace["started_utc"], versions=versions, elapsed_us=elapsed,
                stores=len(trace["trials"]), tick_per_store=tick, wal_lsn_per_store=5*tick,
                publications=tick*len(trace["trials"]), contested_us=stats(calls),
                cold_replay_us=stats(replays), readiness_us=stats(probes), blocked_ready_us=stats(stopped),
                cold_start_us=stats(starts), resume_us=stats(resumed),
                contested_by_end_tick_us={str(t):stats(x) for t,x in histories.items()}, phases=phases)


def compute(project, folder):
    spec = read(folder/"protocol.json")
    need(same(spec,runner.protocol(project)), "driver, plan or project changed")
    need(spec["project"]["loopback_plan.json"] == BASE_PLAN, "base plan digest")
    manifest = read(project/"evidence/inputs.json")
    sources = {"Makefile"}
    for name in ("controlplane", "engine", "tests", "tools"):
        for path in (project/name).rglob("*"):
            if "__pycache__" not in path.parts and path.is_file():
                need(not path.is_symlink(), "unexpected source link")
                sources.add(path.relative_to(project).as_posix())
    need(sources == set(manifest), "source inventory mismatch")
    for name,digest in manifest.items():
        path = (project/name).resolve(strict=True)
        need(project in path.parents and runner.sha(path) == digest, "source changed")
    result = evaluate(spec,read(folder/"trace.json"))
    result["trace_sha256"] = runner.sha(folder/"trace.json")
    result["protocol_sha256"] = runner.sha(folder/"protocol.json")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=HERE.parent/"verifork")
    parser.add_argument("--trial", type=Path, default=HERE/"trial")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    project = args.project.resolve(strict=True)
    folder = args.trial.resolve(strict=True)
    result = compute(project,folder)
    if args.record:
        need(project != folder and project not in folder.parents, "output outside project required")
        runner.write(folder/"summary.json", result)
    need(same(result,read(folder/"summary.json")), "summary changed")
    print(json.dumps({k:v for k,v in result.items() if k != "phases"},indent=2,sort_keys=True))
    if result["violations"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
