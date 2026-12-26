"""Run the existing local VeriFork supervisor trial with five triple-length histories."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
import argparse
import json
import shutil
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
SHAPE = dict(stores=5, phases=4, steps_per_phase=72, contenders=8)
SOURCES = ("loopback.py", "loopback_plan.json", "evidence/inputs.json",
           "tests/integration.py", "tests/backup_checks.py", "tools/replay.py", "tools/backup.py")


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, value):
    with path.open("xb") as handle:
        handle.write((json.dumps(value, sort_keys=True, separators=(",",":"))+"\n").encode())


def protocol(project):
    plan = json.loads((project/"loopback_plan.json").read_bytes())
    plan.update(SHAPE)
    return dict(scope="extended local synthetic loopback", plan=plan,
                project={name: sha(project/name) for name in SOURCES},
                driver_sha256=sha(HERE/"long.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--project", type=Path, default=HERE.parent/"verifork")
    parser.add_argument("--out", type=Path, default=HERE/"trial")
    args = parser.parse_args()
    if not args.run:
        parser.print_help()
        return
    project = args.project.resolve(strict=True)
    out = args.out.resolve()
    if sys.platform != "linux" or project == out or project in out.parents:
        raise SystemExit("Use Linux and a new output directory outside the source tree.")
    go = Path(shutil.which("go") or "missing").resolve(strict=True)
    sys.path[:0] = [str(project), str(project/"tests"), str(project/"tools")]
    import loopback as load
    import integration as it
    import replay
    spec = protocol(project)
    out.mkdir(mode=0o700)
    write(out/"protocol.json", spec)
    plan = spec["plan"]
    with tempfile.TemporaryDirectory(prefix="vf-long-") as tmp:
        work = Path(tmp)
        versions = load.build(work, go, replay)
        load.require(versions["filesystem"] == "ext4", "trial requires local ext4")
        it.CURRENT = work/"veriforkd"
        it.WORKER = work/"verifork_worker"
        trials = []
        started = datetime.now(timezone.utc).isoformat()
        clock = time.monotonic_ns()
        with ThreadPoolExecutor(plan["contenders"]) as pool:
            for store in range(1, plan["stores"]+1):
                folder = it.private(work, "history-"+str(store))
                trials.append(load.exercise(it, folder, store, plan, pool))
                print("Complete stores", store, "elapsed us", load.elapsed(clock), flush=True)
        trace = dict(versions=versions, started_utc=started, elapsed_us=load.elapsed(clock),
                     trials=trials)
        load.require(protocol(project) == spec, "inputs changed")
        write(out/"trace.json", trace)
    print("Trace collected. Run review.py to check recorded state and timing.", flush=True)


if __name__ == "__main__":
    main()
