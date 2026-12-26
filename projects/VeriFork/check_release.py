"""Read-only source and evidence checks. Python standard library, no service startup."""
from __future__ import annotations

import argparse
from collections import Counter
from hashlib import sha256
import json
import runpy
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PROJECT = "VeriFork"
INPUTS = ("Makefile", "controlplane", "engine", "tools", "tests")
ORIGIN = "746374faf555d42b674219dddf72333754e7bb465a8b5049f1aaac71a5ce4715"
FOCUSED = ["TestRestoreRequiresSelectedWorkflow","TestRestoreSelectionBindsAllWorkerFiles","TestRestoreRejectsUnresolvedDecision"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def files():
    current = {}
    for path in ROOT.rglob("*"):
        relative = path.relative_to(ROOT)
        if relative.parts[0] in (".git", "build") or "__pycache__" in relative.parts:
            continue
        require(not path.is_symlink(), "unexpected link")
        if path.is_file() and relative.as_posix() != "release_manifest.json":
            current[relative.as_posix()] = sha256(path.read_bytes()).hexdigest()
    return current


def check_source(current):
    require(current == read(ROOT/"release_manifest.json"), "published file set or contents differ")
    provenance = read(ROOT/"docs"/"source.json")
    require(provenance["sha256"] == ORIGIN and provenance["source_members"] == 37, "wrong baseline")
    original = provenance["preserved"]
    changed = {name for name, expected in original.items() if current.get(name) != expected}
    require(changed == set(["controlplane/internal/api/supervised_store.go","controlplane/cmd/veriforkd/main.go"]) and set(original) <= current.keys(), "unexpected source delta")
    return {key: val for key,val in current.items() if key.split("/")[0] in INPUTS}


def check_scenarios(item):
    proof = item["restore"]
    require(all(proof.get(key) is True for key in (
        "live_copy_refused", "ordinary_older_open", "stale_restore_refused", "stale_bytes_preserved",
        "digest_required", "stale_digest_after_progress_refused")), "restore selection")
    backup = proof["copy"]
    require((backup["publishers"], backup["published"], backup["refused"]) == (2, 1, 1)
            and all(backup[key] is True for key in ("source_unchanged", "occupied_empty_refused",
                    "occupied_nonempty_preserved", "extra_file_refused", "wrong_digest_no_copy", "nested_copy_refused")),
            "cold-copy controls")
    restart = item["recovery"]
    failures = item["configuration"]["current_files"]
    require(set(failures) == {"busy_port","missing_worker","missing_token","zero_budget","bad_tenant","open_empty"}
            and all(value == [] for value in failures.values()), "startup wrote files")
    require(proof["distinct_tenant_http"] == 401 and proof["wrong_tenant_refused"] and proof["wrong_seed_refused"]
            and proof["stable_prior_receipts"] == proof["restored_tick"] == 2
            and proof["calls_after_restore"] == 16 and proof["extra_publications"] == 1
            and proof["final_tick"] == 3 and proof["final_wal_lsn"] == 15, "restored continuation")
    pause = item["pause"]
    require(pause["health_while_stopped"] == pause["state_while_stopped"] == 503 and
            pause["live_while_stopped"] == 200 and pause["probe_timeout_ms"] == 350 and
            pause["probe_timeouts_total"] == 1 and pause["resumed_same_pid"], "stopped worker")
    require(restart["competing_calls"] == 24 and restart["continuation_commits"] == 1 and
            restart["automatic_attempts"] == restart["verified_recoveries"] == 1 and
            restart["worker_sigkills"] == 2 and restart["exhausted_ready_http"] == 503 and
            restart["explicit_reopen_wal_lsn"] == 10 and restart["first_receipt_unchanged"], "receipt replay")


def evidence(folder, expected, go_version=None):
    require(read(folder/"inputs.json") == expected, "different executable inputs")
    report = read(folder/"summary.json")
    commands = read(folder/"commands.json")
    labels = ["go-version", "cxx-version", "build", "process-build", "instrumented",
              "process-instrumented", "vet", "race", "restore-repeat"]
    require([c["label"] for c in commands] == labels and all(c["exit"] == 0 for c in commands),
            "command mismatch")
    require(report["commands"] == len(commands) and report["project"] == PROJECT and
            report["matching_profiles"] is True and report["platform"] == "linux", "summary mismatch")
    if go_version:
        require(report["versions"]["go"] == f"go version go{go_version} linux/amd64", "Go version mismatch")
    by_name = {c["label"]:c["argv"] for c in commands}
    for name in ("build", "instrumented"):
        require(by_name[name][:3] == ["make","-s",name] and
                by_name["process-" + name][4:6] == ["tests/integration.py","--run"], "process setup")
    require(all("-race" in by_name[label] for label in ("race","restore-repeat")) and
            "-count=5" in by_name["restore-repeat"], "race run missing")
    tests = read(folder/"tests.json")
    complete = [(row["package"], row["test"]) for row in tests["race"]]
    top = [name for _,name in complete if "/" not in name]
    require(len(complete) == len(set(complete)) and set(FOCUSED) <= set(top), "missing or duplicate tests")
    require(len(top) == report["total_tests"] == 44 and
            len(complete)-len(top) == report["subtests"] == 31, "test suite coverage")
    counts = Counter(r["test"] for r in tests["repeated"])
    require(counts == Counter(FOCUSED*5) and report["restore_repetitions"] == len(FOCUSED)*5,
            "targeted repetitions")
    scenarios = read(folder/"scenarios.json")
    require(scenarios["build"] == scenarios["instrumented"], "build profiles disagree")
    check_scenarios(scenarios["build"])
    return tests, scenarios


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, help="also compare a fresh replay output directory")
    args = parser.parse_args()
    current = files()
    inputs = check_source(current)
    folder = ROOT/"evidence"
    original = evidence(folder, inputs, "1.27.5")
    require(original == evidence(folder/"go122", inputs, "1.22.2"), "Go replays disagree")
    verify = runpy.run_path(str(ROOT/"verify_loopback.py"))["suite"]
    trial = verify(folder/"loopback")
    require(trial["versions"]["go"] == read(folder/"go122"/"summary.json")["versions"]["go"],
            "loopback compiler mismatch")
    storage = read(folder/"storage.json")
    runpy.run_path(str(ROOT/"storage_drill.py"))["validate"](storage)
    worker = runpy.run_path(str(ROOT/"wal_drill.py"))
    worker["validate_supervisor"](storage)
    wal = read(folder/"wal.json")
    totals = worker["validate"](wal)
    require(storage["versions"] == wal["versions"] and
            wal["versions"]["go"] == trial["versions"]["go"], "storage platform mismatch")
    if args.replay:
        require(original == evidence(args.replay.resolve(), inputs), "independent replay differs")
    print(json.dumps(dict(project=PROJECT, verified_files=len(current), tests=44, subtests=31,
                          focused_repeats=5*len(FOCUSED), profiles=2,
                          go_versions=["1.27.5", "1.22.2"], contested_posts=trial["contested_us"]["n"],
                          publications=trial["publications"], cold_replays=trial["cold_replay_us"]["n"],
                          pauses=trial["resume_us"]["n"], cold_starts=trial["cold_start_us"]["n"],
                          independent_replay=args.replay is not None,
                          supervisor_limits=len(storage["runs"]), **totals), sort_keys=True))


if __name__ == "__main__":
    main()
