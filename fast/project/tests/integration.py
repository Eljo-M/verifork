"""Check live veriforkd processes and an ordinary compiled worker on loopback."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import argparse
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parent))
from backup_checks import backup, controls, inventory
import time

CURRENT = WORKER = None
TENANT="studio"
TOKEN=secrets.token_hex(32)
DIGEST=sha256(TOKEN.encode()).hexdigest()
HEALTH="/api/v1/health"
STATE="/api/v1/state"
STEP="/api/v1/supervised-step"
WAL="verifork.wal"
METADATA="verifork.supervisor.json"
REQUEST={"action":"step","request_id":"publish-revision-7"}


def require(ok,detail):
    if not ok:
        raise RuntimeError(detail)


def wait_for(predicate,description):
    deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        value=predicate()
        if value:
            return value
        time.sleep(.01)
    raise RuntimeError("timeout for "+description)


def configuration(binary,folder,*,mode="init",address="127.0.0.1:0",worker=None,tenant=TENANT,
                  budget=1,seed=28103,token=True,expected=None):
    worker = worker or WORKER
    args=[str(binary),"-coalesce-steps","-supervision",mode,"-addr",address,"-worker-bin",str(worker),"-data-dir",str(folder),
          "-tenant",tenant,"-restart-budget",str(budget),"-seed",str(seed),"-web-dir",""]
    if expected is not None:
        args.extend(["-restore-sha256",expected])
    env={key:os.environ[key] for key in ("HOME","TMPDIR","PATH","GORACE","ASAN_OPTIONS","UBSAN_OPTIONS")
         if key in os.environ}
    if token:
        env["VERIFORK_TOKEN_SHA256"]=DIGEST
    return args,env


def clean_log(raw):
    require(all(x not in raw for x in (TOKEN.encode(),DIGEST.encode(),b"DATA RACE",b"panic:",
                b"AddressSanitizer",b"runtime error:")),"unexpected diagnostic or credential in logs")


def fail_start(binary,folder,marker,**kwargs):
    args,env=configuration(binary,folder,**kwargs)
    p=subprocess.run(args,env=env,stdin=subprocess.DEVNULL,capture_output=True,timeout=15)
    clean_log(p.stderr+p.stdout)
    require(p.returncode==1 and marker.encode() in p.stderr and b"listening on" not in p.stderr,
            ("expected startup refusal",marker,p.returncode))


def private(root,name):
    folder=root/name
    folder.mkdir(mode=0o700)
    return folder


def config_checks(root):
    new={}
    with socket.create_server(("127.0.0.1",0)) as occupied:
        addr="127.0.0.1:"+str(occupied.getsockname()[1])
        for kind in ("busy_port","missing_worker"):
            folder=private(root,"current-"+kind)
            if kind=="busy_port":
                fail_start(CURRENT,folder,"listen failed",address=addr)
            else:
                fail_start(CURRENT,folder,"init failed",worker=root/"not-a-worker")
            new[kind]=sorted(f.name for f in folder.iterdir())
    require(all(not entries for entries in new.values()),"startup wrote before validation")
    for label,options in (("missing_token",{"token":False}),("zero_budget",{"budget":0}),
                          ("bad_tenant",{"tenant":"a/b"}),("open_empty",{"mode":"open"})):
        folder=private(root,label)
        fail_start(CURRENT,folder,"init failed",**options)
        require(not list(folder.iterdir()),label+" left storage")
        new[label]=[]
    return dict(current_files=new)


def request(port,path,body=None,token=TOKEN,tenant=TENANT):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=8)
    try:
        headers={"Content-Type":"application/json","X-Verifork-Tenant":tenant}
        if token is not None:
            headers["Authorization"]="Bearer "+token
        data=None if body is None else json.dumps(body)
        conn.request("GET" if body is None else "POST",path,body=data,headers=headers)
        response=conn.getresponse()
        raw=response.read()
        return response.status,raw
    finally:
        conn.close()


class Daemon:
    def __init__(self,port,process,folder):
        self.port,self.process,self.folder=port,process,folder

    def call(self,path,body=None,status=200,**options):
        code,raw=request(self.port,path,body,**options)
        require(code==status,(path,code,"expected",status))
        return raw

    def read(self,path,status=200):
        return json.loads(self.call(path,status=status))

    def files(self):
        return {p.name:p.read_bytes() for p in self.folder.iterdir() if p.is_file()}

    def worker(self):
        pid=self.read(HEALTH)["worker_pid"]
        fd=os.pidfd_open(pid)
        try:
            status=Path("/proc",str(pid),"status").read_text()
            parent=re.search(r"^PPid:\s+(\d+)$",status,re.MULTILINE)
            require(parent and int(parent[1])==self.process.pid,"verify daemon child")
            return pid,fd
        except BaseException:
            os.close(fd)
            raise


@contextmanager
def serve(binary,folder,*,mode="init",abrupt=False,expected=None):
    args,env=configuration(binary,folder,mode=mode,expected=expected)
    with subprocess.Popen(args,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE) as proc:
        child=None
        try:
            require(select.select([proc.stderr],[],[],15)[0],"daemon startup deadline")
            line=proc.stderr.readline()
            clean_log(line)
            result=re.search(rb"veriforkd listening on http://127\.0\.0\.1:(\d+) ",line)
            require(result,"daemon failed to start")
            d=Daemon(int(result[1]),proc,folder)
            health=d.read(HEALTH)
            require(health["status"]=="ok" and health["supervised_steps"],"startup readiness")
            if abrupt:
                _,child=d.worker()
            yield d
        finally:
            if proc.poll() is None:
                proc.kill() if abrupt else proc.terminate()
            try:
                _,logs=proc.communicate(timeout=12)
                if child is not None:
                    require(select.select([child],[],[],6)[0],"worker survived daemon exit")
            except subprocess.TimeoutExpired:
                proc.kill()
                if child is not None and not select.select([child],[],[],0)[0]:
                    signal.pidfd_send_signal(child,signal.SIGKILL)
                proc.communicate(timeout=5)
                raise
            finally:
                if child is not None:
                    os.close(child)
            clean_log(logs)
            require(proc.returncode==(-signal.SIGKILL if abrupt else 0),"unexpected daemon exit")
            fd=os.open(folder,os.O_RDONLY|os.O_DIRECTORY)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:
                os.close(fd)


@contextmanager
def paused(d):
    pid,fd=d.worker()
    try:
        signal.pidfd_send_signal(fd,signal.SIGSTOP)
        wait_for(lambda:re.search(r"^State:\s+T",Path("/proc",str(pid),"status").read_text(),re.MULTILINE),
                 "real stopped worker")
        yield pid,fd
    finally:
        if not select.select([fd],[],[],0)[0]:
            signal.pidfd_send_signal(fd,signal.SIGCONT)
        os.close(fd)


def stopped_controls(root,binary):
    folder=private(root,"stopped-current")
    with serve(binary,folder) as d:
        body=d.call(STEP,REQUEST)
        before=d.files()
        with paused(d) as (pid,_):
            code=503
            sample=d.read(HEALTH,code)
            d.call(STATE,status=code)
            require(d.read("/livez")=={"alive":True},"daemon no longer live")
            require(sample["worker_process_alive"] and not sample["worker_responsive"] and
                    sample["reason"]=="worker probe timeout" and sample["worker_probe_timeouts_total"]==1 and
                    sample["worker_probe_timeout_ms"]==350 and sample["restart_attempts"]==0 and
                    "tick" not in sample and "wal_lsn" not in sample,"stalled worker status")
            def probe(i):
                if i%2:
                    return json.loads(d.call("/readyz",status=503))["worker_probe_timeouts_total"]
                raw=d.call(STEP,dict(action="step",request_id="defer-this"),status=503)
                require(b"worker probe timeout" in raw,"wrong rejection")
                return None
            with ThreadPoolExecutor(12) as pool:
                values=list(pool.map(probe,range(24)))
            require(values.count(1)==12 and values.count(None)==12,"repeated contacts queued more probes")
            require(d.files()==before,"readiness checks modified store")
        def healthy():
            code,raw=request(d.port,HEALTH)
            return json.loads(raw) if code==200 else None
        resumed=wait_for(healthy,"same worker after SIGCONT")
        require(resumed["worker_pid"]==pid and resumed["restart_attempts"]==0 and
                d.call(STEP,REQUEST)==body and d.files()==before,"resume changed committed state")
        ready=d.read("/readyz")
        require(ready["worker_probe_timeouts_total"]==1 and ready["ready"] and ready["worker_responsive"] and
                ready["tick"]==1 and ready["wal_lsn"]==5,"resume counters")
        d.call("/livez",status=401,token=None)
        d.call("/readyz",status=401,tenant="other")
    result=dict(health_while_stopped=code,state_while_stopped=code,
                resumed_same_pid=True,no_restart_consumed=True,receipt_and_store_unchanged=True)
    result.update(repeated_readiness_checks=values.count(1),blocked_steps=values.count(None),
                  live_while_stopped=200,probe_timeout_ms=sample["worker_probe_timeout_ms"],
                  reason=sample["reason"],probe_timeouts_total=ready["worker_probe_timeouts_total"])
    return result

def recovery(root):
    folder=private(root,"recovery")
    with serve(CURRENT,folder,abrupt=True) as d:
        receipt=d.call(STEP,REQUEST)
        expected=json.loads(receipt)
        require(expected==dict(tenant=TENANT,receipt=dict(request_id=REQUEST["request_id"],tick=1,branch_id=2)),
                "first commit")
        prior=(folder/WAL).read_bytes()
    for name,options in (("wrong_seed",{"seed":22}),("wrong_tenant",{"tenant":"other"})):
        fail_start(CURRENT,folder,"init failed",mode="open",**options)
        require((folder/WAL).read_bytes()==prior,name)
    with serve(CURRENT,folder,mode="open") as d:
        fail_start(CURRENT,folder,"init failed",mode="open")
        require(d.call(STEP,REQUEST)==receipt and (folder/WAL).read_bytes()==prior,"cold restart replay")
        with paused(d) as (pid,fd):
            require(d.read("/readyz",503)["reason"]=="worker probe timeout","no stall")
            signal.pidfd_send_signal(fd,signal.SIGKILL)
            require(select.select([fd],[],[],8)[0],"worker did not exit")
        def replacement():
            status,raw=request(d.port,"/readyz")
            sample=json.loads(raw)
            return sample if status==200 and sample["worker_pid"]!=pid else None
        ready=wait_for(replacement,"verified replacement")
        require(ready["worker_restarts"]==ready["verified_recoveries"]==ready["restart_attempts"]==
                ready["restart_limit"]==ready["worker_probe_timeouts_total"]==1 and
                ready["worker_process_alive"] and ready["worker_responsive"] and ready["wal_lsn"]==5,
                "replacement counter mismatch")
        require(d.call(STEP,REQUEST)==receipt and (folder/WAL).read_bytes()==prior,"worker replacement replay")
        second={"action":"step","request_id":"continue-revision-8"}
        with ThreadPoolExecutor(12) as pool:
            bodies=list(pool.map(lambda _:d.call(STEP,second),range(24)))
        require(len(set(bodies))==1 and json.loads(bodies[0])["receipt"]["tick"]==2,"competing calls")
        after=d.read("/readyz")
        require(after["tick"]==after["committed_branches"]==2 and after["wal_lsn"]==10,"extra commit")
        journal=(folder/WAL).read_bytes()
        _,fd=d.worker()
        try:
            signal.pidfd_send_signal(fd,signal.SIGKILL)
            require(select.select([fd],[],[],8)[0],"second worker exit")
        finally:
            os.close(fd)
        def failed():
            code,raw=request(d.port,"/readyz")
            sample=json.loads(raw)
            return sample if code==503 and sample.get("reason")=="supervised restart budget exhausted" else None
        final=wait_for(failed,"terminal refusal")
        require(final["restart_attempts"]==1 and final["verified_recoveries"]==1 and
                "wal_lsn" not in final and not final["worker_process_alive"] and
                d.read("/livez")=={"alive":True},"terminal counters")
        d.call(STATE,status=503)
        d.call(STEP,second,status=503)
        require((folder/WAL).read_bytes()==journal,"blocked request changed bytes")
    with serve(CURRENT,folder,mode="open") as d:
        require(d.call(STEP,REQUEST)==receipt and d.call(STEP,second)==bodies[0] and
                (folder/WAL).read_bytes()==journal,"reopen changed receipts")
        summary=d.read("/readyz")
        require(summary["restart_attempts"]==summary["verified_recoveries"]==summary["worker_restarts"]==
                summary["worker_probe_timeouts_total"]==0 and summary["tick"]==summary["committed_branches"]==2 and
                summary["wal_lsn"]==10,"restart counter scopes")
    return dict(daemon_sigkill=1,worker_sigkills=2,automatic_attempts=1,verified_recoveries=1,
                exhausted_ready_http=503,exhausted_live_http=200,blocked_operation_http=503,
                first_receipt_unchanged=True,competing_calls=24,continuation_commits=1,
                explicit_reopen_tick=2,explicit_reopen_wal_lsn=10,reset_process_counters=True,
                refused_starts=["wrong_seed","wrong_tenant","second_writer"])


def selected_restore(root):
    source = private(root, "original")
    with serve(CURRENT, source) as daemon:
        first = daemon.call(STEP, REQUEST)
        backup(source, root / "live", reject="Store busy")
        require(not (root / "live").exists(), "live copy")
    older = root / "earlier"
    prior = backup(source, older)
    second_step = dict(action="step", request_id="restore-second")
    with serve(CURRENT, source, mode="open") as daemon:
        second = daemon.call(STEP, second_step)
        require(daemon.read("/readyz")["tick"] == 2, "second step")
    archive = root / "archive"
    selected = backup(source, archive)
    require(prior != selected, "same digest for two workflows")
    copy_cases = controls(root, archive, selected, prior)
    # An authentic older store opens normally. Selection must reject it.
    with serve(CURRENT, older, mode="open") as daemon:
        require(daemon.read("/readyz")["tick"] == 1 and daemon.call(STEP,REQUEST) == first,
                "earlier workflow unavailable")
    before = inventory(older)
    fail_start(CURRENT, older, "selected recovery point mismatch", mode="restore", expected=selected)
    require(inventory(older) == before, "failed selection changed history")
    for invalid in ("", "A"*64, "short"):
        fail_start(CURRENT, archive, "restore requires", mode="restore", expected=invalid)
    fail_start(CURRENT, archive, "requires restore mode", mode="open", expected=selected)
    fail_start(CURRENT, archive, "init failed", mode="restore", expected=selected, tenant="another")
    fail_start(CURRENT, archive, "init failed", mode="restore", expected=selected, seed=2)
    restored = root / "restored"
    require(backup(archive, restored, selected) == selected, "copy differs")
    with serve(CURRENT, restored, mode="restore", expected=selected) as daemon:
        status = daemon.read("/readyz")
        require(status["tick"] == 2 and status["wal_lsn"] == 10 and status["restart_attempts"] == 0,
                "wrong restored point")
        daemon.call(STEP, REQUEST, status=401, tenant="other")
        previous = (restored / WAL).read_bytes()
        require(daemon.call(STEP,REQUEST) == first and daemon.call(STEP,second_step) == second
                and (restored / WAL).read_bytes() == previous, "receipt changed on restore")
        new = dict(action="step", request_id="after-restore")
        with ThreadPoolExecutor(8) as pool:
            receipts = list(pool.map(lambda _:daemon.call(STEP,new),range(16)))
        require(len(set(receipts)) == 1 and json.loads(receipts[0])["receipt"]["tick"] == 3,
                "continuation duplicated")
    fail_start(CURRENT, restored, "selected recovery point mismatch", mode="restore", expected=selected)
    with serve(CURRENT, restored, mode="open") as daemon:
        after = daemon.read("/readyz")
        require(after["tick"] == after["committed_branches"] == 3 and after["wal_lsn"] == 15
                and daemon.call(STEP,new) == receipts[0] and daemon.call(STEP,REQUEST) == first,
                "continuation lost at cold restart")
    require(backup(archive, expected=selected) == selected, "backup changed")
    return dict(copy=copy_cases, live_copy_refused=True, ordinary_older_open=True,
                stale_restore_refused=True, stale_bytes_preserved=True, digest_required=True,
                wrong_tenant_refused=True, wrong_seed_refused=True, distinct_tenant_http=401,
                stable_prior_receipts=2, calls_after_restore=16, extra_publications=1,
                restored_tick=2, final_tick=3, final_wal_lsn=15, stale_digest_after_progress_refused=True)


def main():
    global CURRENT, WORKER
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", action="store_true")
    parser.add_argument("--daemon", type=Path)
    parser.add_argument("--worker", type=Path)
    args = parser.parse_args()
    if not args.run:
        parser.print_help()
        return
    if not args.daemon or not args.worker:
        parser.error("--daemon and --worker are required")
    CURRENT = args.daemon.resolve(strict=True)
    WORKER = args.worker.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="verifork-review-") as folder:
        root = Path(folder)
        result = dict(configuration=config_checks(root), pause=stopped_controls(root,CURRENT),
                      recovery=recovery(root), restore=selected_restore(root))
        print(json.dumps(result,sort_keys=True))


if __name__ == "__main__":
    main()
