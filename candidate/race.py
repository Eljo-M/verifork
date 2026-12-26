"""Check the candidate evidence read-only or rebuild and test a fresh Linux copy."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE / "prepare.py"))
API = "github.com/Eljo-M/verifork/controlplane/internal/api"
EXTRA = "controlplane/internal/api/coalescing_test.go"
FOCUS = sorted("TestCoalescing" + name for name in (
    "DistinctAndDuplicate", "ValidationBeforeJoin", "CanceledCaller", "FailureAndClose",
    "RechecksStoreBeforeReplyDelivered", "Disabled", "WorkerExit", "SeparateServers"))
REPEATS = 5


def require(ok, error):
    if not ok:
        raise ValueError(error)


def encode(obj):
    return (json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()


def expected(test):
    return dict(original=P["ORIGINAL"], candidate=P["CANDIDATE"],
                test_sha256=P["digest"](test), repeated=sorted(FOCUS * REPEATS))


def extract(output):
    rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    require(not any(row["Action"] in ("skip", "fail") for row in rows), "skipped or failed test")
    require(all(row["Package"] == API for row in rows), "unexpected package")
    require(sum(r["Action"] == "pass" and not r.get("Test") for r in rows) == 1, "missing package pass")
    return sorted(r["Test"] for r in rows if r.get("Test") and r["Action"] == "pass")


def run(files, test):
    require(sys.platform == "linux", "requires Linux")
    result = {}
    with tempfile.TemporaryDirectory(prefix="verifork-coalesce-") as tmp:
        root = Path(tmp)
        src = root / "source"
        staged = {**files, EXTRA: test}
        P["materialize"](staged, src)
        P["compare"](staged, src)
        env = dict(PATH="/usr/bin:/bin", HOME=tmp, TMPDIR=tmp, GOCACHE=str(root / "cache"),
                   GOPATH=str(root / "path"), GOMAXPROCS="3", GOPROXY="off", GOSUMDB="off",
                   GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOTELEMETRY="off",
                   CGO_ENABLED="1", GORACE="atexit_sleep_ms=0", LC_ALL="C.UTF-8",
                   ASAN_OPTIONS="halt_on_error=1", UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")

        def command(label, args, cwd=src, expect=0):
            proc = subprocess.run(args, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                                  capture_output=True, text=True, timeout=360)
            raw = proc.stdout + proc.stderr
            require(proc.returncode == expect and not any(x in raw for x in
                    ("DATA RACE", "panic:", "runtime error:", "AddressSanitizer")),
                    f"failed {label}, exit {proc.returncode}")
            print("PASS", label, flush=True)
            return raw

        result["versions"] = dict(go=command("go", ["go","version"]).strip(),
                                  cxx=command("g++", ["g++","--version"]).splitlines()[0],
                                  python=sys.version.split()[0])
        result["original"] = P["ORIGINAL"]
        result["candidate"] = P["digest"]((src / P["INVENTORY"]).read_bytes())
        result["test_sha256"] = P["digest"]((src / EXTRA).read_bytes())
        out = root / "instrumented"
        command("instrumented", ["make", "-s", "instrumented", "OUT=" + str(out)])
        env["VERIFORK_WORKER_BIN"] = str(out / "verifork_worker")
        output = command("race", ["go","test","-race","-buildvcs=false","-json","-timeout=180s",
                         f"-count={REPEATS}", "-run", "^TestCoalescing", "./internal/api"], src / "controlplane")
        result["repeated"] = extract(output)
        P["compare"](staged, src)
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--project", type=Path, default=P["BASE"])
    cli.add_argument("--run", type=Path, metavar="NEW_JSON", help="run fresh on Linux and create new evidence")
    args = cli.parse_args()
    source = args.project.resolve(strict=True)
    files = P["prepare"](source)
    if (HERE / "project").exists():
        P["compare"](files, HERE / "project")
    test = (HERE / "coalescing_test.go").read_bytes()
    wanted = expected(test)
    if args.run:
        require(not args.run.exists() and not args.run.is_symlink(), "choose a new evidence path")
        data = encode(run(files, test))
    else:
        data = (HERE / "race.json").read_bytes()
    versions = json.loads(data)["versions"]
    require(set(versions) == {"go","cxx","python"} and versions["go"].startswith("go version go") and
            " linux/" in versions["go"] and versions["cxx"].startswith("g++ ") and
            versions["python"].startswith("3."), "unexpected toolchain evidence")
    require(data == encode(dict(wanted, versions=versions)), "unexpected test or scenario evidence")
    if args.run:
        with args.run.open("xb") as f:
            f.write(data)
    print("PASS candidate evidence", len(FOCUS), "focused tests,",
          len(wanted["repeated"]), "race passes")


if __name__ == "__main__":
    main()
