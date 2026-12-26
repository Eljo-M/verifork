"""Check the cached-root trial against both earlier five-store measurements."""
from hashlib import sha256
from pathlib import Path
import argparse
import importlib.util
import json

HERE = Path(__file__).resolve().parent
REPEAT = HERE.parent/("repeat" if (HERE.parent/"stress").is_dir() else "vf-repeat")
PROJECT = HERE/"project"
MANIFEST = "4bdb69c6712322ef3f8918f5b94b283a2b60c7dde96a0e5d7a3a904cff73ecf6"
PROTOCOL = "6a6b9d2ca0497df3f3f6d4a0f30a9f89380f46158eda5ca4789af7710e74cb03"
EXTRA = {
    "engine/include/verifork/cow_hamt.hpp": "1dba9b77869ee1d289bc5d10fd3c7d89df8bea483a4944c296fed1d7faffbd8f",
    "engine/src/core/cow_hamt.cpp": "df6baa093ad843be881ddd7cac495b3ceb2a37c498a278556dd1fc8f10158ac5",
}


def comparison_module():
    path = REPEAT/"check.py"
    if sha256(path.read_bytes()).hexdigest() != "893b5daa852d08b3a7179e8cdcf9ff6b6f9f0e180dba0c39b2508a98d98d332d":
        raise ValueError("repeat checker changed")
    spec = importlib.util.spec_from_file_location("vf_comparison",path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


prior = comparison_module()
read, same, need = prior.read, prior.same, prior.need
EXPECTED = {"publication_receipts":1440, "replayed_receipts":3600, "checkpoints":20,
            prior.review.WAL:20, prior.review.META:20, prior.review.SB:20}


def preflight():
    baseline = prior.preflight()
    folder = REPEAT/"trial"
    earlier = prior.review.compute(prior.CANDIDATE,folder)
    need(same(earlier,read(folder/"summary.json")), "coalescing-only summary")
    comparison = prior.compare(baseline,earlier,folder)
    need(same(comparison,read(folder/"comparison.json")), "coalescing-only comparison")
    need(comparison["identical_records"] == EXPECTED, "earlier state mismatch")
    need(earlier["trace_sha256"] == "39d3522643c587d12e7ecc3b105b414109b7642fa3f1d8b9075ccd98babf3369",
         "coalescing-only trace")
    need(earlier["violations"] == [dict(measurement="store-5/phase-4/contested_us/p95",
                                       observed_us=551552,limit_us=500000)], "prior timing miss")
    manifest = PROJECT/"evidence/inputs.json"
    need(prior.sha(manifest) == MANIFEST, "cached-root inventory")
    previous = read(prior.CANDIDATE/"evidence/inputs.json")
    current = read(manifest)
    need(current.keys() == previous.keys() and len(current) == 51, "different input set")
    need({k:v for k,v in current.items() if v != previous[k]} == EXTRA, "unexpected source change")
    for name,digest in current.items():
        need(prior.sha(PROJECT/name) == digest, "changed build input "+name)
    for name in ("loopback.py","loopback_plan.json","tests/integration.py"):
        need((PROJECT/name).read_bytes() == (prior.CANDIDATE/name).read_bytes(), "driver or flag")
    return baseline,comparison["candidate"]


def compute(folder):
    baseline,coalesced = preflight()
    result = prior.review.compute(PROJECT,folder)
    need(result["protocol_sha256"] == PROTOCOL, "cached-root protocol")
    need(result["trace_sha256"] != coalesced["trace_sha256"], "reused trace")
    # compare() binds a protocol and input inventory per build. Isolate these
    # three build parameters in a separate module, preserving both old checks.
    current = comparison_module()
    current.PROTOCOL = PROTOCOL
    current.MANIFEST = MANIFEST
    current.CHANGED = {**prior.CHANGED, **EXTRA}
    comparison = current.compare(baseline,result,folder)
    need(comparison["identical_records"] == EXPECTED, "different settled records or receipts")
    traces = [read(d/"trace.json")["trials"] for d in (prior.STRESS/"trial",REPEAT/"trial",folder)]
    for store in range(5):
        for phase in range(4):
            a,b,c = (trace[store][phase] for trace in traces)
            for stage in ("pause","reopen"):
                for event in ("before","after"):
                    need(a[stage][event] == b[stage][event] == c[stage][event], "store inventory drift")
            need(a["settled"] == b["settled"] == c["settled"], "different stopped files")
    comparison["coalescing_only"] = coalesced
    comparison["candidate_configuration"] = "coalescing plus immutable-root hash memoization"
    return result,comparison


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--trial", type=Path, default=HERE/"trial")
    parser.add_argument("--record", action="store_true", help="record a newly collected trace")
    args = parser.parse_args()
    folder = args.trial.resolve(strict=True)
    if args.record:
        need(HERE in folder.parents and folder != PROJECT and PROJECT not in folder.parents,
             "choose a trial directory outside the project under fast")
    summary,comparison = compute(folder)
    for name,data in (("summary.json",summary),("comparison.json",comparison)):
        if args.record:
            prior.review.runner.write(folder/name,data)
        need(same(data,read(folder/name)), "changed "+name)
    print(json.dumps(comparison,indent=2,sort_keys=True))
    if summary["violations"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
