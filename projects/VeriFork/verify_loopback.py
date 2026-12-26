"""Recompute loopback acceptance from portable JSON without running service code."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parent
PLAN_SHA256 = "f7437865b8b00915ae44e5dd328f1792ce80e3a41c6f43a1f12832dd2e3d93d4"
META, WAL, SB, LOCK = ("verifork.supervisor.json", "verifork.wal", "verifork.sb", "verifork.supervisor.lock")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False)


def timing(us):
    require(type(us) is int and us > 0, "invalid latency")
    return us


def percentiles(values):
    ordered = sorted(map(timing, values))
    def at(p):
        return ordered[(len(ordered)*p + 99)//100 - 1]
    return dict(n=len(ordered), p50=at(50), p95=at(95), p99=at(99), max=ordered[-1])


def receipt(store, tick):
    expected = dict(tenant="studio", receipt=dict(request_id=f"store-{store}-step-{tick}",
                                                  tick=tick, branch_id=tick+1))
    raw = json.dumps(expected, separators=(",", ":")) + "\n"
    return sha256(raw.encode()).hexdigest()


def stable_files(event):
    files = event["before"]
    require(set(files) == {META, WAL, SB, LOCK} and files == event["after"] and
            all(re.fullmatch("[a-f0-9]{64}", value) for value in files.values()) and
            files[LOCK] == sha256(b"").hexdigest(), "store changed")
    return files


def compute(directory, *, test_trace=None):
    protocol = read(directory/"protocol.json")
    require(protocol == {p.name: sha256(p.read_bytes()).hexdigest() for p in
            (ROOT/"loopback_plan.json", ROOT/"loopback.py", ROOT/"evidence/inputs.json")}
            and protocol["loopback_plan.json"] == PLAN_SHA256, "trial or plan changed")
    plan = read(ROOT/"loopback_plan.json")
    trace = read(directory/"trace.json") if test_trace is None else test_trace
    versions = trace["versions"]
    require(versions["filesystem"] in ("ext4", "xfs", "btrfs") and
            versions["go"].startswith("go version go") and "linux/" in versions["go"], "trial platform")
    contested, replayed, probes, restarts, resumes, phases = [], [], [], [], [], []

    def probe(row, n, timeouts=0, stopped=False):
        us = timing(row["us"])
        require(us <= plan["ready_max_us"], "readiness latency")
        tick = None if stopped else n
        expected = dict(http=503 if stopped else 200, us=us, tick=tick, committed=tick,
                        lsn=None if stopped else n*5, timeouts=timeouts, restarts=0)
        require(canonical(row) == canonical(expected), "wrong readiness or publication count")
        probes.append(us)

    def check_phase(values):
        stats = percentiles(values)
        for key, limit in plan["per_phase_post_limits_us"].items():
            require(stats[key] <= limit, f"phase {key}: {stats[key]} us exceeds {limit} us")
        return stats

    require(len(trace["trials"]) == plan["stores"], "missing store")
    for store, trial in enumerate(trace["trials"], 1):
        require(len(trial) == plan["phases"], "missing phase")
        tick = 0
        last_wal = None
        for phase in trial:
            require(len(phase["batches"]) == plan["steps_per_phase"], "missing batch")
            calls, cold = [], []
            for batch in phase["batches"]:
                tick += 1
                require(batch["receipt"] == receipt(store, tick) and len(batch["us"]) == plan["contenders"],
                        "wrong batch receipt or sample count")
                calls.extend(batch["us"])
                probe(batch["ready"], tick)
            pause = phase["pause"]
            probe(pause["stopped"], tick, 1, True)
            probe(pause["resumed"], tick, 1)
            require(pause["same_pid"] is True and pause["live"] == 200 and pause["blocked"] == 503 and
                    timing(pause["resume_us"]) <= plan["resume_max_us"], "pause outcome")
            resumes.append(pause["resume_us"])
            files = stable_files(pause)
            settled = phase["settled"]
            require(set(settled) == set(files) and re.fullmatch("[a-f0-9]{64}", settled[SB]) and
                    all(settled[key] == files[key] for key in (META, WAL, LOCK)), "shutdown changed history")
            external = "\n".join(["verifork-cold-v1", settled[META], settled[WAL], settled[SB], ""])
            require(sha256(external.encode()).hexdigest() == phase["checkpoint"] and
                    files[WAL] != last_wal, "cold checkpoint")
            last_wal = files[WAL]
            reopen = phase["reopen"]
            probe(reopen["initial"], tick)
            probe(reopen["final"], tick)
            require(timing(reopen["startup_us"]) <= plan["cold_start_max_us"], "cold start latency")
            restarts.append(reopen["startup_us"])
            after = stable_files(reopen)
            require(all(files[key] == after[key] for key in (META, WAL)), "reopen changed history")
            require(len(reopen["samples"]) == tick, "missing replay")
            for index, (us, digest) in enumerate(reopen["samples"]):
                require(digest == receipt(store, tick-index), "replayed receipt changed")
                cold.append(us)
            phases.append(dict(store=store, tick=tick, contested_us=check_phase(calls), replay_us=check_phase(cold)))
            contested.extend(calls)
            replayed.extend(cold)
    elapsed = timing(trace["elapsed_us"])
    require(elapsed >= sum(replayed) + sum(resumes) + sum(restarts) +
            sum(max(batch["us"]) for trial in trace["trials"] for phase in trial for batch in phase["batches"]),
            "elapsed time inconsistent with sequential workload")
    return dict(project="VeriFork", elapsed_us=elapsed, versions=versions, started_utc=trace["started_utc"],
                stores=len(trace["trials"]), tick_per_store=tick, wal_lsn_per_store=tick*5,
                publications=tick*len(trace["trials"]), contested_us=percentiles(contested),
                cold_replay_us=percentiles(replayed), readiness_us=percentiles(probes),
                cold_start_us=percentiles(restarts), resume_us=percentiles(resumes), phases=phases,
                trace_sha256=sha256((directory/"trace.json").read_bytes()).hexdigest())


def verify(directory):
    summary = compute(directory)
    require(canonical(summary) == canonical(read(directory/"summary.json")), "loopback summary differs")
    return summary


def suite(folder):
    """Pool the individual samples only after every phase in every run passes."""
    runs = [folder/f"run{i}" for i in (1, 2, 3)]
    results = [verify(path) for path in runs]
    require(len({r["trace_sha256"] for r in results}) == len(runs) and
            len({r["started_utc"] for r in results}) == len(runs) and
            all(r["versions"] == results[0]["versions"] for r in results), "repeat provenance")
    phases = [phase for path in runs for store in read(path/"trace.json")["trials"] for phase in store]
    def timings(group):
        return [us for phase in group for batch in phase["batches"] for us in batch["us"]]
    return dict(versions=results[0]["versions"], runs=len(runs), stores=sum(r["stores"] for r in results),
                elapsed_us=sum(r["elapsed_us"] for r in results),
                publications=sum(r["publications"] for r in results), contested_us=percentiles(timings(phases)),
                first_half_us=percentiles(timings(phases[::2])), second_half_us=percentiles(timings(phases[1::2])),
                cold_replay_us=percentiles([us for p in phases for us,_ in p["reopen"]["samples"]]),
                cold_start_us=percentiles([p["reopen"]["startup_us"] for p in phases]),
                resume_us=percentiles([p["pause"]["resume_us"] for p in phases]),
                stopped_ready_us=percentiles([p["pause"]["stopped"]["us"] for p in phases]),
                ready_max_us=max(r["readiness_us"]["max"] for r in results))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, help="an individual trial directory")
    parser.add_argument("--record", action="store_true", help="write a new summary outside the release tree")
    args = parser.parse_args()
    if not args.directory:
        require(not args.record, "--record requires a trial directory")
        print(canonical(suite(ROOT/"evidence/loopback")))
        return
    folder = args.directory.resolve()
    if args.record:
        require(folder != ROOT and ROOT not in folder.parents, "cannot write in release")
        result = compute(folder)
        with (folder/"summary.json").open("x", encoding="utf-8", newline="\n") as out:
            out.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(canonical(verify(folder)))


if __name__ == "__main__":
    main()
