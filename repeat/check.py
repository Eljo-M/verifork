"""Verify both traces, or opt in to a fresh five-store candidate run on Linux."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse
import json
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PACKAGED = (ROOT/"stress").is_dir()
STRESS = ROOT/("stress" if PACKAGED else "vf-long")
BASE = ROOT/("projects/VeriFork" if PACKAGED else "verifork")
CANDIDATE = ROOT/("candidate" if PACKAGED else "vf-candidate")/"project"
sys.path.insert(0, str(STRESS))
import review
from review import need, read, same

BASE_PROTOCOL = "da4473bb6c4cfd0c97df99bc27e324fe1cbeb0f1361d2c83ae86d3d8fc7fdf36"
BASE_TRACE = "67374b1ca6b16db67527ce6fcc5f2860bb27f4a80eeec34a1445614486e897ba"
PROTOCOL = "fb424bd49f77580179925f76987aa64f2d0e2e26caa672d5682c2866794c17d3"
MANIFEST = "e1898428455fbd866378bd5af5731a70dc5b956ed15fb9c13ff8cbd1fb4656a6"
CHANGED = {
    "controlplane/cmd/veriforkd/main.go": "b0e96548e51b436f194232e76ea36d02e0aa1801f30a9c646f73ae982eab9aed",
    "controlplane/internal/api/coalescing.go": "de9b865c786edde6c3b145e97feb9722aa934129f2adc329732bb6daec9fc968",
    "controlplane/internal/api/server.go": "d1ef75ef07561d24836698f84359571f97e576f87b2bf0f8efe3730903f41566",
    "controlplane/internal/api/supervised.go": "c98f00c6096b45d67d1c5659648eb5c0cc58c2d52d28a57c19374eee92d8693f",
    "tests/integration.py": "c73c3dc8bd8dbb4b1d381674c5f9fe572968a380fea6d5c7b7cbf48fcdf38c75",
}


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def preflight():
    old = STRESS/"trial"
    baseline = review.compute(BASE,old)
    need(same(baseline,read(old/"summary.json")), "baseline summary drift")
    need(baseline["protocol_sha256"] == BASE_PROTOCOL and baseline["trace_sha256"] == BASE_TRACE,
         "baseline changed")
    need(baseline["violations"] == [dict(measurement="store-1/phase-4/contested_us/p95",
                                        observed_us=563406,limit_us=500000)], "baseline miss changed")
    need(sha(CANDIDATE/"evidence/inputs.json") == MANIFEST, "candidate inventory")
    first, second = (read(folder/"evidence/inputs.json") for folder in (BASE,CANDIDATE))
    delta = {k:second.get(k) for k in set(first)|set(second) if first.get(k) != second.get(k)}
    need(delta == CHANGED and len(second) == 51, "candidate changes")
    for name,digest in second.items():
        need(sha(CANDIDATE/name) == digest, "candidate file changed")
    for name in ("loopback.py","loopback_plan.json"):
        need(sha(BASE/name) == sha(CANDIDATE/name), "harness or base plan changed")
    name = "tests/integration.py"
    launch = (BASE/name).read_bytes()
    need(launch.replace(b'args=[str(binary),"-supervision"',
                        b'args=[str(binary),"-coalesce-steps","-supervision"',1)
         == (CANDIDATE/name).read_bytes(), "launch change exceeds the single opt-in flag")
    return baseline


def distribution(samples):
    """Independent nearest-rank check via integer counts in the empirical CDF."""
    hist = Counter(samples)
    n = sum(hist.values())
    result = {"n":n,"max":max(hist)}
    total = 0
    for v,w in sorted(hist.items()):
        total += w
        for p in (50,95,99):
            if 100*total >= p*n:
                result.setdefault(f"p{p}",v)
    return result


def compare(baseline, candidate, folder):
    old = STRESS/"trial"
    need(candidate["protocol_sha256"] == PROTOCOL, "repeat protocol changed")
    before, after = (read(d/"protocol.json") for d in (old,folder))
    need(same(before["plan"],after["plan"]) and before["driver_sha256"] == after["driver_sha256"],
         "different driver or workload")
    need(baseline["trace_sha256"] != candidate["trace_sha256"]
         and baseline["started_utc"] != candidate["started_utc"], "distinct traces required")
    trials = [read(d/"trace.json")["trials"] for d in (old,folder)]
    matched = Counter()
    for i in range(5):
        for j in range(4):
            prior, current = (group[i][j] for group in trials)
            for left,right in zip(prior["batches"],current["batches"],strict=True):
                need(left["receipt"] == right["receipt"], "different publication receipt")
                matched["publication_receipts"] += 1
            for left,right in zip(prior["reopen"]["samples"],current["reopen"]["samples"],strict=True):
                need(left[1] == right[1], "different replay receipt")
                matched["replayed_receipts"] += 1
            for key in (review.WAL,review.META,review.SB):
                matched[key] += prior["settled"][key] == current["settled"][key]
            matched["checkpoints"] += prior["checkpoint"] == current["checkpoint"]
    metrics = {}
    for label, rows, checked in zip(("baseline","candidate"),trials,(baseline,candidate)):
        posts, cold, p95s = [], [], []
        for i,phase in enumerate(p for store in rows for p in store):
            samples = [us for batch in phase["batches"] for us in batch["us"]]
            replay = [us for us,_ in phase["reopen"]["samples"]]
            posts.extend(samples)
            cold.extend(replay)
            for name,xs in (("contested_us",samples), ("replay_us",replay)):
                need(distribution(xs) == checked["phases"][i][name], "phase percentiles")
            p95s.append(distribution(samples)["p95"])
        need(len(posts) == 11520 and len(cold) == 3600, "sample counts")
        need(distribution(posts) == checked["contested_us"] and distribution(cold) == checked["cold_replay_us"],
             "pooled percentiles")
        metrics[label] = dict(elapsed_us=checked["elapsed_us"], pooled_p95_us=distribution(posts)["p95"],
                              pooled_replay_p95_us=distribution(cold)["p95"], worst_phase_p95_us=max(p95s),
                              final_phase_p95_us=p95s[3::4], violations=checked["violations"],
                              trace_sha256=checked["trace_sha256"])
    return dict(scope="one local run per configuration", same_versions=baseline["versions"] == candidate["versions"],
                candidate_manifest_sha256=MANIFEST, modified_files=CHANGED, identical_records=dict(matched),
                **metrics)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, default=HERE/"trial")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true", help="start a fresh isolated trial and record it")
    mode.add_argument("--record", action="store_true", help="save a new summary of a collected trace")
    args = parser.parse_args()
    folder = args.trial.resolve()
    base = preflight()
    if args.run or args.record:
        need(HERE in folder.parents, "choose a new output directory under repeat")
    if args.run:
        need(sys.platform == "linux" and not folder.exists(), "Linux and an unused directory required")
        subprocess.run([sys.executable,"-I","-B","-S",STRESS/"long.py","--run",
                        "--project", CANDIDATE, "--out",folder], check=True)
    trial = review.compute(CANDIDATE,folder)
    comparison = compare(base,trial,folder)
    for filename, data in (("summary.json",trial), ("comparison.json",comparison)):
        if args.run or args.record:
            review.runner.write(folder/filename,data)
        need(same(data,read(folder/filename)), "record changed "+filename)
    print(json.dumps(comparison,indent=2,sort_keys=True))
    if trial["violations"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
