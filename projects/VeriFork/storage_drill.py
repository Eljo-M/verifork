"""Inject a per-process output file limit into a private Linux test daemon."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import argparse
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
LIMITS=(0,1,32,127)


def check(v,label):
    if not v:
        raise ValueError(label)


def trial(it, folder, limit):
    import resource
    first={"action":"step","request_id":"published-before"}
    second={"action":"step","request_id":"pending-during"}
    def head():
        return {name:sha256((folder/name).read_bytes()).hexdigest() for name in (it.METADATA,it.WAL)}
    with it.serve(it.CURRENT,folder) as d:
        one=d.call(it.STEP,first)
        old=head()
        check((folder/it.METADATA).stat().st_size>limit,"limit did not constrain the record")
        check(d.process.poll() is None,"test daemon gone")
        pid=d.process.pid
        previous=resource.prlimit(pid,resource.RLIMIT_FSIZE)
        check(previous[0]==resource.RLIM_INFINITY or previous[0]>limit,"existing limit is too low")
        try:
            resource.prlimit(pid,resource.RLIMIT_FSIZE,(limit,previous[1]))
            observed=resource.prlimit(pid,resource.RLIMIT_FSIZE)[0]
            check(observed==limit,"soft limit")
            status,raw=it.request(d.port,it.STEP,second)
            check(status==503 and b"ambiguous durable state" in raw,"missing uncertain state")
            check(head()==old and not list(folder.glob(".vf-pending-*")),"partial publication")
        finally:
            if d.process.poll() is None:
                resource.prlimit(pid,resource.RLIMIT_FSIZE,previous)
        check(resource.prlimit(pid,resource.RLIMIT_FSIZE)==previous,"limit restoration")
        d.call("/readyz",status=503)
        d.call(it.STEP,second,status=503)
        d.call(it.STATE,status=503)
        d.call("/livez",status=200)
        check(head()==old,"unavailable workflow advanced")
    check(head()==old,"shutdown changed history")
    with it.serve(it.CURRENT,folder,mode="open") as d:
        before=d.read("/readyz")
        check(before["tick"]==1 and before["wal_lsn"]==5 and d.call(it.STEP,first)==one,
              "incorrect reopen")
        check(head()==old,"replayed receipt changed history")
        with ThreadPoolExecutor(8) as pool:
            body=list(pool.map(lambda _:d.call(it.STEP,second), range(8)))
        check(len(set(body))==1 and json.loads(body[0])["receipt"]==
              dict(tick=2,request_id=second["request_id"],branch_id=3),"commit count after reopen")
        new=head()
    with it.serve(it.CURRENT,folder,mode="open") as d:
        latest=d.read("/readyz")
        check(latest["tick"]==latest["committed_branches"]==2 and latest["wal_lsn"]==10,"wrong tick")
        check(d.call(it.STEP,first)==one and d.call(it.STEP,second)==body[0],"receipt drift")
        check(head()==new and all(old[name]!=new[name] for name in old),"publication evidence")
    return dict(limit=observed, refusal=status, post_limit={"ready":503,"write":503,"state":503,"live":200},
                prior=old, settled=new, original=sha256(one).hexdigest(), resumed=sha256(body[0]).hexdigest(),
                callers=len(body), tick=latest["tick"], wal=latest["wal_lsn"],stale_temporary_files=0)


def validate(report):
    check(report["source"]==sha256((ROOT/"storage_drill.py").read_bytes()).hexdigest(),"stale drill")
    check(report["inputs"]==sha256((ROOT/"evidence/inputs.json").read_bytes()).hexdigest(),"build provenance")
    check(report["versions"]["filesystem"] in ("ext4","xfs","btrfs"),"local storage")
    for limit,row in zip(LIMITS,report["runs"],strict=True):
        check(type(row["limit"]) is int and row["limit"]==limit and row["refusal"]==503 and
              row["post_limit"]=={"ready":503,"write":503,"state":503,"live":200},"failure not contained")
        check(row["tick"]==2 and row["wal"]==10 and row["callers"]==8 and row["stale_temporary_files"]==0,
              "recovery totals")
        check(set(row["prior"])==set(row["settled"])=={"verifork.supervisor.json","verifork.wal"},
              "store components")
        for key,value in row["prior"].items():
            other=row["settled"][key]
            check(len(bytes.fromhex(value))==len(bytes.fromhex(other))==32 and value!=other,"head hashes")
        for part,name,tick in (("original","published-before",1),("resumed","pending-during",2)):
            value={"tenant":"studio","receipt":{"request_id":name,"tick":tick,"branch_id":tick+1}}
            check(row[part]==sha256((json.dumps(value,separators=(",",":"))+"\n").encode()).hexdigest(),
                  "receipt identity")


def main():
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run",type=Path,help="New record outside this source tree. Linux only.")
    args=cli.parse_args()
    if args.run is None:
        validate(json.loads((ROOT/"evidence/storage.json").read_bytes()))
    else:
        dest=args.run.resolve()
        check(sys.platform=="linux" and not dest.is_relative_to(ROOT) and not dest.exists(),"new external record required")
        sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools"),str(ROOT)]
        import integration as it
        import replay,loopback
        with tempfile.TemporaryDirectory(prefix="vf-store-") as tmp:
            work=Path(tmp)
            versions=loopback.build(work,Path(shutil.which("go")).resolve(),replay)
            it.CURRENT,it.WORKER=work/"veriforkd",work/"verifork_worker"
            rows=[trial(it,it.private(work,"store-"+str(size)),size) for size in LIMITS]
            report=dict(versions=versions,runs=rows,source=sha256(Path(__file__).read_bytes()).hexdigest(),
                        inputs=sha256((ROOT/"evidence/inputs.json").read_bytes()).hexdigest())
            validate(report)
            with dest.open("x",encoding="utf8",newline="\n") as f:
                f.write(json.dumps(report,indent=2,sort_keys=True)+"\n")
    print("PASS 4 per-process storage limits, 32 post-restart requests and four single continuations")


if __name__=="__main__":
    main()
