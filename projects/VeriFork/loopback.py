"""Opt in to an offline Linux rebuild and disposable supervised loopback trial."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
PLAN = ROOT / "loopback_plan.json"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def elapsed(start):
    return (time.monotonic_ns() - start + 999) // 1000


def build(work, go, replay):
    staging = work / "src"
    inputs = replay.copy_inputs(staging)
    require(inputs == json.loads((ROOT / "evidence/inputs.json").read_bytes()), "source mismatch")
    env = dict(PATH=f"{go.parent}:/usr/bin:/bin", HOME=str(work), TMPDIR=str(work),
               GOCACHE=str(work/"cache"), GOPATH=str(work/"path"), GOMAXPROCS="4",
               GOTOOLCHAIN="local", GOWORK="off", GOENV="off", GOTELEMETRY="off",
               GOPROXY="off", GOSUMDB="off", LC_ALL="C.UTF-8")
    def run(*args):
        p = subprocess.run(args, env=env, cwd=staging, timeout=300, capture_output=True,
                           text=True, stdin=subprocess.DEVNULL)
        require(p.returncode == 0, f"{args[0]} failed, exit {p.returncode}")
        return p.stdout.strip()

    info = dict(go=run("go", "version"), cxx=run("g++", "--version").splitlines()[0],
                python=platform.python_version(), kernel=platform.release(),
                filesystem=run("findmnt", "-n", "-o", "FSTYPE", "-T", str(work)))
    require(info["filesystem"] in {"ext4", "xfs", "btrfs"}, "set TMPDIR to a local disk filesystem")
    run("make", "-s", "build", "OUT=" + str(work))
    require(inputs == replay.source_manifest(staging), "build changed source")
    print("Built normal profile on", info["filesystem"], info["go"], flush=True)
    return info


def ready(d, tick, timeouts, status=200):
    start = time.monotonic_ns()
    r = d.read("/readyz", status)
    us = elapsed(start)
    require(r["worker_probe_timeouts_total"] == timeouts and
            r["restart_attempts"] == r["verified_recoveries"] == r["worker_restarts"] == 0 and
            r["worker_process_alive"] and r["worker_probe_timeout_ms"] == 350, "probe counters")
    if status == 200:
        require(r["ready"] and r["worker_responsive"] and
                r["tick"] == r["committed_branches"] == tick and r["wal_lsn"] == tick * 5,
                "wrong publication count")
    else:
        require(not r["ready"] and not r["worker_responsive"] and
                r["reason"] == "worker probe timeout" and
                not {"tick","committed_branches","wal_lsn"}.intersection(r), "incorrect stopped status")
    return dict(http=status, us=us, tick=r.get("tick"), committed=r.get("committed_branches"),
                lsn=r.get("wal_lsn"), timeouts=timeouts, restarts=r["restart_attempts"]), r["worker_pid"]


def body(store, tick):
    return dict(action="step", request_id=f"store-{store}-step-{tick}")


def post(it, d, store, tick, barrier=None):
    if barrier is not None:
        barrier.wait(timeout=5)
    start = time.monotonic_ns()
    raw = d.call(it.STEP, body(store, tick))
    us = elapsed(start)
    expected = dict(tenant=it.TENANT, receipt=dict(request_id=body(store, tick)["request_id"],
                                                  tick=tick, branch_id=tick+1))
    require(json.loads(raw) == expected, "wrong receipt")
    return us, raw


def pause(it, d, tick):
    before = it.inventory(d.folder)
    with it.paused(d) as (pid, _):
        stopped, seen = ready(d, tick, 1, 503)
        require(seen == pid and d.read("/livez") == {"alive": True}, "paused liveness")
        raw = d.call(it.STEP, dict(action="step", request_id="deferred"), status=503)
        require(b"worker probe timeout" in raw, "wrong write refusal")
        require(before == it.inventory(d.folder), "pause changed store")
        start = time.monotonic_ns()
    # A prior outstanding ping can still be draining just after SIGCONT.
    def responsive():
        status, raw = it.request(d.port, it.HEALTH)
        if status == 503:
            require(json.loads(raw)["reason"] == "worker probe timeout", "unrelated outage")
            return False
        require(status == 200, "resume failure")
        return True
    it.wait_for(responsive, "worker resume")
    resumed, seen = ready(d, tick, 1)
    us = elapsed(start)
    after = it.inventory(d.folder)
    require(pid == seen and before == after, "resume changed process or store")
    return dict(stopped=stopped, resumed=resumed, same_pid=True, live=200, blocked=503,
                before=before, after=after, resume_us=us)


def exercise(it, folder, store, plan, pool):
    receipts = {}
    phases = []
    for phase in range(plan["phases"] + 1):
        tick = len(receipts)
        start = time.monotonic_ns()
        with it.serve(it.CURRENT, folder, mode="open" if tick else "init") as d:
            probe, _ = ready(d, tick, 0)
            startup_us = elapsed(start)
            if tick:
                before = it.inventory(folder)
                for key in (it.WAL, it.METADATA):
                    require(before[key] == phases[-1]["pause"]["after"][key], "cold reopen changed history")
                samples = []
                for n in reversed(receipts):
                    us, data = post(it, d, store, n)
                    require(data == receipts[n], "cold replay receipt mismatch")
                    samples.append([us, sha256(data).hexdigest()])
                final, _ = ready(d, tick, 0)
                after = it.inventory(folder)
                require(before == after, "replay changed store")
                phases[-1]["reopen"] = dict(startup_us=startup_us, initial=probe, final=final,
                                             before=before, after=after, samples=samples)
            if phase == plan["phases"]:
                break
            batches = []
            for _ in range(plan["steps_per_phase"]):
                tick += 1
                count = plan["contenders"]
                barrier = threading.Barrier(count)
                results = list(pool.map(lambda _: post(it, d, store, tick, barrier), range(count)))
                raw = results[0][1]
                require(all(r == raw for _,r in results), "duplicate returned different receipt")
                receipts[tick] = raw
                probe, _ = ready(d, tick, 0)
                batches.append(dict(us=[t for t,_ in results], receipt=sha256(raw).hexdigest(), ready=probe))
            phases.append(dict(batches=batches, pause=pause(it, d, tick)))
        # Shutdown flushes a fresh superblock generation. Capture the stopped
        # store separately and require the same supervisor decision and WAL.
        settled = it.inventory(folder)
        for key in (it.WAL, it.METADATA):
            require(settled[key] == phases[-1]["pause"]["after"][key], "shutdown changed history")
        phases[-1]["settled"] = settled
        phases[-1]["checkpoint"] = it.backup(folder)
        require(it.inventory(folder) == settled, "cold inspection changed store")
        print("Store", store, "settled at tick", tick, flush=True)
    return phases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--out", type=Path, help="new sibling directory for the trace and summary")
    parser.add_argument("--go", type=Path)
    args = parser.parse_args()
    if not args.run:
        parser.print_help()
        return
    require(sys.platform == "linux" and args.out, "Linux and --out are required")
    go = Path(args.go or shutil.which("go") or "missing").resolve()
    require(go.is_file() and go.name == "go", "need installed Go")
    out = args.out.resolve()
    require(ROOT != out and ROOT not in out.parents, "choose a new directory outside this project")
    out.mkdir(mode=0o700, parents=True)
    sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"tools")]
    import integration as it
    import replay
    plan = json.loads(PLAN.read_bytes())
    hashes = {p.name: sha256(p.read_bytes()).hexdigest() for p in (PLAN, ROOT/"loopback.py", ROOT/"evidence/inputs.json")}
    replay.write(out/"protocol.json", hashes)
    with tempfile.TemporaryDirectory(prefix="vf-load-") as temp:
        work = Path(temp)
        versions = build(work, go, replay)
        it.CURRENT, it.WORKER = work/"veriforkd", work/"verifork_worker"
        started = datetime.now(timezone.utc).isoformat()
        clock = time.monotonic_ns()
        with ThreadPoolExecutor(plan["contenders"]) as pool:
            trials = [exercise(it, it.private(work, str(i)), i, plan, pool)
                      for i in range(1, plan["stores"]+1)]
        result = dict(versions=versions, started_utc=started, elapsed_us=elapsed(clock), trials=trials)
        replay.write(out/"trace.json", result)
    subprocess.run([sys.executable, "-I", "-B", "-S", ROOT/"verify_loopback.py",
                    out, "--record"], check=True)


if __name__ == "__main__":
    main()
