"""Exercise supervised Linux worker write limits, or just verify the saved observations."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from struct import pack
import argparse
import json
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
META, WAL, SB, LOCK = ("verifork.supervisor.json", "verifork.wal", "verifork.sb", "verifork.supervisor.lock")
AMBIGUOUS = "supervision refused ambiguous durable state"
NAMES = tuple(f"wal-{i}" for i in range(1, 6))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(raw):
    return sha256(raw).hexdigest()


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode()


def request(name):
    return {"action": "step", "request_id": name}


def receipt(name, tick, branch):
    return dict(request_id=name, tick=tick, branch_id=branch)


def reply(name, tick, branch):
    return compact(dict(tenant="studio", receipt=receipt(name, tick, branch))) + b"\n"


# Independent reconstruction of this fixed synthetic workflow's five v2 records.
def crc32c(raw):
    crc = 0xffffffff
    for byte in raw:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82f63b78 if crc & 1 else 0)
    return crc ^ 0xffffffff


def records(name, tick, branch, previous):
    group = 1001 + previous
    def field(data):
        return pack("<I", len(data)) + data

    def put(key, value, version=1):
        return pack("<IQ", 0, version) + field(key.encode()) + field(value)

    cursor = dict(seed=28103, tick=tick, branch_id=branch)
    items = [
        (1, pack("<QQQ", 1, group, branch)),
        (2, put(f"wf/tick/{tick}", f"committed-v{tick}".encode())),
        (2, put("wf/control/v1/cursor", compact(cursor), tick)),
        (2, put("wf/control/v1/requests/" + name, compact(receipt(name, tick, branch)))),
        (8, pack("<QQ", group, branch)),
    ]
    result = []
    for lsn, (kind, payload) in enumerate(items, previous+1):
        header = pack("<IHHQQQI", 0x5646574c, 1, kind, lsn, branch, 1, len(payload))
        result.append(header + payload + pack("<I", crc32c(header + payload)))
    return result


def initial(names):
    return b"".join(b"".join(records(name, i, i+1, (i-1)*5)) for i, name in enumerate(names, 1))


BASE = initial(NAMES[:3])
APPEND = records(NAMES[3], 4, 5, 15)


def cuts():
    offset = 0
    for i, record in enumerate(APPEND):
        # Block the next append, or leave a short header, payload or checksum.
        yield offset, i, "boundary"
        yield offset+1, i, "header"
        yield offset+36+(len(record)-40)//2, i, "payload"
        yield offset+len(record)-1, i, "checksum"
        offset += len(record)
    yield offset, 5, "complete"


def checkpoint(files):
    require(set(files) == {META, WAL, SB, LOCK} and files[LOCK] == digest(b"") and
            files[WAL] == digest(BASE), "backup inventory")
    for value in files.values():
        require(len(value) == 64 and bytes.fromhex(value).hex() == value, "file digest")
    return digest("\n".join(["verifork-cold-v1", files[META], files[WAL], files[SB], ""]).encode())


def decision(state_hash, pending=""):
    head = dict(Size=len(BASE), LSN=15, Branches=4, Tick=3, CursorVersion=3,
                LastWinner=4, StateHash=state_hash, SHA256=digest(BASE))
    raw = compact(dict(Format=1, Tenant="studio", Seed=28103, Head=head, Pending=pending))
    return digest(digest(raw).encode() + b"\n" + raw + b"\n")


def validate_supervisor(report):
    """Also check the daemon drill's observed journal digests against the v2 encoder."""
    names = ["published-before", "pending-during"]
    for row in report["runs"]:
        for n, field in enumerate(["prior", "settled"], 1):
            require(row[field][WAL] == digest(initial(names[:n])) and
                    row[field] == report["runs"][0][field], "inconsistent daemon journal or decision")


def head(d, status=200):
    value = d.read("/readyz", status)
    if status == 503:
        require(not value["ready"] and value["reason"] == AMBIGUOUS and
                not {"tick", "committed_branches", "wal_lsn"}.intersection(value), "stale state")
    else:
        require(value["ready"] and value["worker_responsive"] and value["supervised_steps"], "not ready")
    return dict(http=status, tick=value.get("tick"), commits=value.get("committed_branches"),
                lsn=value.get("wal_lsn"), attempts=value["restart_attempts"],
                starts=value["worker_restarts"], recoveries=value["verified_recoveries"])


def replay_saved(it, d, saved):
    before = it.inventory(d.folder)
    for name, expected in zip(NAMES, saved):
        require(d.call(it.STEP, request(name)) == expected, "changed receipt")
    require(it.inventory(d.folder) == before, "replay changed storage")
    return len(saved)


def restrict(it, d, limit):
    import os
    import resource
    import select
    # Require a stopped process, a pidfd, its parent (it.paused) and our own executable.
    with it.paused(d) as (pid, fd):
        require(Path("/proc", str(pid), "exe").samefile(it.WORKER) and
                not select.select([fd], [], [], 0)[0], "unexpected worker")
        old = resource.prlimit(pid, resource.RLIMIT_FSIZE)
        require(old[0] == resource.RLIM_INFINITY or old[0] > limit, "existing soft limit")
        resource.prlimit(pid, resource.RLIMIT_FSIZE, (limit, old[1]))
        observed = resource.prlimit(pid, resource.RLIMIT_FSIZE)
        require(observed == (limit, old[1]), "worker limit mismatch")
        monitor = os.dup(fd)
    try:
        status, body = it.request(d.port, it.STEP, request(NAMES[3]))
        exited = bool(select.select([monitor], [], [], 0)[0])
        if not exited:
            # Only the complete-step control is expected to retain this worker.
            with it.paused(d) as (same, _):
                require(same == pid and not select.select([monitor], [], [], 0)[0], "worker changed")
                resource.prlimit(same, resource.RLIMIT_FSIZE, old)
                require(resource.prlimit(same, resource.RLIMIT_FSIZE) == old, "limit restoration")
        return observed[0], status, body, exited
    finally:
        os.close(monitor)


def drill(it, root, archive, chosen, saved, offset, count, kind):
    attempt = root / "attempt"
    it.backup(archive, attempt, chosen)
    partial = kind not in ("boundary", "complete")
    with it.serve(it.CURRENT, attempt, mode="open") as d:
        require((attempt/WAL).read_bytes() == BASE and len(BASE) > 1024, "unexpected baseline")
        before = json.loads((attempt/META).read_bytes().splitlines()[1])
        limit, status, raw, exited = restrict(it, d, len(BASE)+offset)
        observed = head(d, status)
        wal = (attempt/WAL).read_bytes()
        row = dict(extra_bytes=offset, complete_records=count, cut=kind, soft_limit=limit,
                   worker_exited=exited, http=status, ready=observed, observed_bytes=len(wal),
                   observed_wal=digest(wal))
        if partial:
            require(status == 503 and raw == (AMBIGUOUS+"\n").encode(), "missing refusal")
            current = json.loads((attempt/META).read_bytes().splitlines()[1])
            require(current == dict(before, Pending=NAMES[3]) and
                    wal == BASE+b"".join(APPEND)[:offset], "unexpected partial history")
            quarantine = it.inventory(attempt)
            require(d.read("/livez") == {"alive": True}, "liveness")
            d.call(it.STATE, status=503)
            d.call(it.STEP, request(NAMES[3]), status=503)
            require(it.inventory(attempt) == quarantine, "refusal changed store")
        else:
            require(status == 200, "whole-record recovery failed")
            fourth = raw
    if partial:
        # Keep the suspect bytes untouched. Exercise preflight on a disposable replica.
        require(it.inventory(attempt) == quarantine, "shutdown changed suspect bytes")
        clone = root/"inspection"
        shutil.copytree(attempt, clone)
        it.fail_start(it.CURRENT, clone, "preflight", mode="open")
        it.fail_start(it.CURRENT, clone, "preflight", mode="restore", expected=chosen)
        it.backup(clone, root/"refused", reject="unsettled supervisor decision")
        require(not (root/"refused").exists() and it.inventory(clone) == quarantine, "quarantine modified")
        active = root/"recovered"
        verified = it.backup(archive, active, chosen)
        with it.serve(it.CURRENT, active, mode="restore", expected=chosen) as d:
            row["recovery"] = dict(checkpoint=verified, ready=head(d), verified=replay_saved(it, d, saved),
                                   pending=current["Pending"], blocked=dict(state=503, write=503, live=200),
                                   refused=["open", "restore", "backup"], suspect=quarantine)
            # This fixture has exactly three acknowledgments and no outside effects.
            with ThreadPoolExecutor(8) as pool:
                replies = list(pool.map(lambda _: d.call(it.STEP, request(NAMES[3])), range(8)))
            require(len(set(replies)) == 1, "recovery duplicated receipt")
            fourth = replies[0]
            row["recovery"].update(callers=len(replies), advanced=head(d))
        require(it.inventory(attempt) == quarantine, "restore changed suspect")
    else:
        active = attempt
    row["fourth"] = digest(fourth)
    with it.serve(it.CURRENT, active, mode="open") as d:
        row["reopened"] = head(d)
        row["replayed"] = replay_saved(it, d, saved+[fourth])
        fifth = d.call(it.STEP, request(NAMES[4]))
        row["continued"] = head(d)
        row["fifth"] = digest(fifth)
        row["final_wal"] = digest((active/WAL).read_bytes())
    with it.serve(it.CURRENT, active, mode="open") as d:
        row["final"] = head(d)
        row["verified"] = replay_saved(it, d, saved+[fourth, fifth])
        require(digest((active/WAL).read_bytes()) == row["final_wal"], "cold drift")
    return row


def provenance():
    return {name: digest((ROOT/name).read_bytes()) for name in
            ("wal_drill.py", "loopback.py", "evidence/inputs.json")}


def run(destination):
    require(sys.platform == "linux" and not destination.is_relative_to(ROOT) and
            not destination.exists(), "Linux and a fresh output file outside the tree required")
    sys.path[:0] = [str(ROOT/"tests"), str(ROOT/"tools"), str(ROOT)]
    import integration as it
    import loopback
    import replay
    report = dict(source=provenance(), started_utc=datetime.now(timezone.utc).isoformat(), rows=[])
    with tempfile.TemporaryDirectory(prefix="vf-wal-") as tmp:
        work = Path(tmp)
        report["versions"] = loopback.build(work, Path(shutil.which("go")).resolve(), replay)
        it.CURRENT, it.WORKER = work/"veriforkd", work/"verifork_worker"
        original, archive = it.private(work, "original"), work/"archive"
        with it.serve(it.CURRENT, original) as d:
            saved = [d.call(it.STEP, request(name)) for name in NAMES[:3]]
        chosen = it.backup(original, archive)
        saved_head = json.loads((archive/META).read_bytes().splitlines()[1])["Head"]
        report.update(selected=chosen, files=it.inventory(archive), receipts=list(map(digest, saved)),
                      state_hash=str(saved_head["StateHash"]))
        for offset, count, kind in cuts():
            row = drill(it, it.private(work, str(offset)), archive, chosen, saved, offset, count, kind)
            print(kind, offset, row["http"], row["final"]["lsn"], flush=True)
            report["rows"].append(row)
        require(it.backup(archive, expected=chosen) == chosen and
                it.inventory(archive) == it.inventory(original) == report["files"], "backup changed")
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    validate(report)
    with destination.open("x", encoding="utf-8", newline="\n") as out:
        out.write(json.dumps(report, sort_keys=True, indent=2)+"\n")
    return report


def state(tick, lsn, replacements=0):
    return dict(http=200 if tick is not None else 503, tick=tick, commits=tick, lsn=lsn,
                attempts=replacements, starts=replacements, recoveries=replacements)


def validate(report):
    require(report["source"] == provenance(), "build inputs or drill changed")
    require(report["versions"]["filesystem"] in {"ext4", "xfs", "btrfs"} and
            "linux/" in report["versions"]["go"], "platform")
    require(datetime.fromisoformat(report["started_utc"]) < datetime.fromisoformat(report["finished_utc"]),
            "trial times")
    chosen = checkpoint(report["files"])
    require(chosen == report["selected"] and report["receipts"] ==
            [digest(reply(name, i, i+1)) for i, name in enumerate(NAMES[:3], 1)], "selected history")
    state_hash = int(report["state_hash"])
    require(decision(state_hash) == report["files"][META], "saved decision mismatch")
    pending = decision(state_hash, NAMES[3])
    paused_block = None
    for row, (offset, count, kind) in zip(report["rows"], cuts(), strict=True):
        partial = kind not in ("boundary", "complete")
        extra = count if kind == "boundary" else 0
        branch = 6 if extra else 5
        prefix = b"".join(APPEND[:extra])
        committed = BASE + prefix + b"".join(records(NAMES[3], 4, branch, 15+extra))
        observed = BASE+b"".join(APPEND)[:offset] if partial else committed
        final = committed + b"".join(records(NAMES[4], 5, branch+1, 20+extra))
        expected = dict(extra_bytes=offset, complete_records=count, cut=kind,
                        soft_limit=len(BASE)+offset, worker_exited=kind != "complete",
                        http=503 if partial else 200, observed_bytes=len(observed), observed_wal=digest(observed),
                        ready=state(None, None) if partial else state(4, 20+extra, int(kind == "boundary")),
                        fourth=digest(reply(NAMES[3], 4, branch)), fifth=digest(reply(NAMES[4], 5, branch+1)),
                        reopened=state(4, 20+extra), continued=state(5, 25+extra), final=state(5, 25+extra),
                        replayed=4, verified=5, final_wal=digest(final))
        if partial:
            suspect = row["recovery"]["suspect"]
            if paused_block is None:
                paused_block = suspect[SB]
            require(set(suspect) == {META,WAL,SB,LOCK} and suspect[WAL] == digest(observed)
                    and suspect[LOCK] == digest(b"") and suspect[META] == pending != report["files"][META]
                    and suspect[SB] == paused_block and
                    all(len(bytes.fromhex(v)) == 32 for v in suspect.values()), "suspect files")
            expected["recovery"] = dict(checkpoint=chosen, ready=state(3,15), verified=3, pending=NAMES[3],
                                        blocked=dict(state=503,write=503,live=200), refused=["open","restore","backup"],
                                        suspect=suspect, callers=8, advanced=state(4,20))
        require(json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True),
                f"unexpected outcome at WAL offset {offset}")
    return dict(worker_limits=len(report["rows"]), short_records=15, selected_recoveries=15,
                replacement_recoveries=5, complete_controls=1)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run", type=Path, help="Linux only. Write a new record outside the project.")
    args = cli.parse_args()
    report = run(args.run.resolve()) if args.run else json.loads((ROOT/"evidence/wal.json").read_bytes())
    print(json.dumps(validate(report), sort_keys=True))


if __name__ == "__main__":
    main()
