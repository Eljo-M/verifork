"""Rebuild VeriFork on Linux and exercise only disposable stores and loopback."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PROJECT = "VeriFork"
MODULE = "controlplane"
DAEMON = "veriforkd"
INPUTS = ("Makefile", MODULE, "engine", "tools", "tests")
FOCUSED = ["TestRestoreRequiresSelectedWorkflow","TestRestoreSelectionBindsAllWorkerFiles","TestRestoreRejectsUnresolvedDecision"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def write(path, data):
    path.write_bytes((json.dumps(data, indent=2, sort_keys=True) + "\n").encode())


def source_manifest(base):
    files = {}
    for name in INPUTS:
        path = base / name
        for entry in sorted(path.rglob("*")) if path.is_dir() else [path]:
            if entry.is_file() and "__pycache__" not in entry.parts:
                files[entry.relative_to(base).as_posix()] = sha256(entry.read_bytes()).hexdigest()
    return files


def copy_inputs(target):
    snapshot = source_manifest(ROOT)
    for name in snapshot:
        src, dst = ROOT / name, target / name
        require(not src.is_symlink() and ROOT in src.resolve().parents, "unexpected source link")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    require(snapshot == source_manifest(target), "input staging changed source bytes")
    return snapshot


def passed_tests(output):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    results = [r for r in rows if r.get("Test") and r["Action"] in ("skip","fail","pass")]
    require(results and all(r["Action"] == "pass" for r in results), "failed or skipped test")
    return sorted(({"package": r["Package"], "test": r["Test"]} for r in results),
                  key=lambda row: (row["package"], row["test"]))


def run_suite(go, work, out):
    staged = work / "src"
    inputs = copy_inputs(staged)
    started = time.monotonic()
    env = dict(PATH=f"{go.parent}:/usr/bin:/bin", HOME=str(work), TMPDIR=str(work),
               GOCACHE=str(work/"go-cache"), GOPATH=str(work/"go-path"),
               GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", GOWORK="off",
               GOENV="off", GOTELEMETRY="off", CGO_ENABLED="1", GOMAXPROCS="4",
               GORACE="atexit_sleep_ms=0", LC_ALL="C.UTF-8",
               ASAN_OPTIONS="halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
    commands = []

    def run(label, args, cwd=staged, **settings):
        begin = time.monotonic()
        process = subprocess.run(args, cwd=cwd, env=dict(env, **settings), stdin=subprocess.DEVNULL,
                                 text=True, capture_output=True, timeout=600)
        output = process.stdout + process.stderr
        require(process.returncode == 0 and not any(marker in output for marker in
                ("DATA RACE", "panic:", "runtime error:", "AddressSanitizer")),
                f"{label} failed, exit {process.returncode}. Re-run the corresponding target in a clean directory.")
        scrubbed = [str(x).replace(str(work), "$WORK").replace(sys.executable, "python3") for x in args]
        commands.append(dict(label=label, exit=0, seconds=round(time.monotonic()-begin, 3),
                             argv=scrubbed, cwd=cwd.relative_to(staged).as_posix()))
        print("PASS", label, flush=True)
        return process.stdout

    versions = dict(go=run("go-version", ["go","version"]).strip(), python=sys.version.split()[0])
    versions["cxx"] = run("cxx-version", ["g++", "--version"]).splitlines()[0]
    observation = {}
    for profile in ("build", "instrumented"):
        directory = work / profile
        run(profile, ["make", "-s", profile, "OUT=" + str(directory)])
        args = [sys.executable, "-I", "-B", "-S", "tests/integration.py", "--run",
                "--daemon", directory / DAEMON, "--worker", directory / "verifork_worker"]
        observation[profile] = json.loads(run("process-" + profile, args))
    require(observation["build"] == observation["instrumented"], "behavior changed between builds")
    location = staged / MODULE
    env["VERIFORK_WORKER_BIN"] = str(work/"instrumented"/"verifork_worker")
    run("vet", ["go","vet","./..."], location)
    opts = ["go","test","-race","-buildvcs=false","-json","-timeout=180s"]
    full = passed_tests(run("race", [*opts,"-count=1","./..."], location))
    repeats = passed_tests(run("restore-repeat", [*opts, "-count=5", "-run", "^TestRestore", "./internal/api"], location))
    require(sorted(r["test"] for r in repeats) == sorted(FOCUSED * 5), "missing targeted repetition")
    require(len(set((r["package"], r["test"]) for r in full)) == len(full), "duplicate test")
    top = sum("/" not in item["test"] for item in full)
    require(top == 44 and len(full)-top == 31, "unexpected suite size")
    require(source_manifest(staged) == inputs, "source changed during replay")
    summary = dict(project=PROJECT, versions=versions, platform="linux", commands=len(commands),
                   total_tests=top, subtests=len(full)-top, restore_repetitions=len(repeats),
                   matching_profiles=True, elapsed_seconds=round(time.monotonic()-started,3),
                   finished_utc=datetime.now(timezone.utc).isoformat())
    write(out/"commands.json", commands)
    write(out/"inputs.json", inputs)
    write(out/"tests.json", dict(race=full, repeated=repeats))
    write(out/"scenarios.json", observation)
    write(out/"summary.json", summary)
    print(json.dumps(summary, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true", help="compile code and run local process tests")
    parser.add_argument("--go", type=Path, help="path to an installed Go executable")
    parser.add_argument("--out", type=Path, help="new evidence directory outside this project")
    args = parser.parse_args()
    if not args.run:
        parser.print_help()
        return
    require(sys.platform == "linux", "Linux required")
    go = Path(args.go or shutil.which("go") or "missing").resolve()
    require(go.name == "go" and go.is_file(), "supply a local Go executable")
    with tempfile.TemporaryDirectory(prefix="verifork-") as temp:
        work = Path(temp)
        out = args.out.resolve() if args.out else work/"results"
        if args.out:
            require(out != ROOT and ROOT not in out.parents, "choose a fresh output folder outside the project")
        out.mkdir(parents=True)
        run_suite(go, work, out)


if __name__ == "__main__":
    main()
