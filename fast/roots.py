"""Verify recorded root comparisons offline. Use --run for an isolated Linux rebuild."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
import argparse, json, sys, subprocess, tempfile, shutil

ROOT = Path(__file__).resolve().parent
SOURCES = ("include/verifork/cow_hamt.hpp","include/verifork/types.hpp","src/core/cow_hamt.cpp")
FLAGS = ["-std=c++20","-O2","-pthread","-Iinclude","test_roots.cpp","src/core/cow_hamt.cpp","-o","roots"]
TRACE = "0b9d160cc19d88f886899e53b0567f230b72f24dd4682f6ed35136e2174e4f17"


def verify(result, roots):
    expected = dict(roots=2013,retained=1757,primed_edits=256,readers=8,
                    passes_per_binary=2,identical=True,trace_sha256=TRACE,flags=FLAGS,
                    runner_sha256=sha256(Path(__file__).read_bytes()).hexdigest())
    for name,root in roots.items():
        expected[name]={f:sha256((root/"engine"/f).read_bytes()).hexdigest() for f in SOURCES}
        expected[name]["test_roots.cpp"]=sha256((ROOT/"test_roots.cpp").read_bytes()).hexdigest()
    if expected["original"] == expected["candidate"]:
        raise ValueError("missing uncached comparison")
    if not isinstance(result.get("compiler"),str) or not result["compiler"].startswith("g++"):
        raise ValueError("missing compiler record")
    expected["compiler"]=result["compiler"]
    if json.dumps(result,sort_keys=True)!=json.dumps(expected,sort_keys=True):
        raise ValueError("root checks, source identities or baseline trace differ")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run",action="store_true",help="compile and run the comparison on Linux")
    cli.add_argument("--out",type=Path,help="write a new report, default stdout only")
    args = cli.parse_args()
    previous = ROOT.parent/"candidate/project"
    if not previous.is_dir():
        previous = ROOT.parent/"vf-candidate/project"
    roots = {"original":previous, "candidate":ROOT/"project"}
    if not args.run:
        if args.out:
            cli.error("--out requires --run")
        saved=json.loads((ROOT/"roots.json").read_bytes())
        verify(saved,roots)
        print(json.dumps(saved,sort_keys=True))
        return
    if sys.platform!="linux":
        cli.error("--run requires Linux with g++")
    with tempfile.TemporaryDirectory(prefix="vf-roots-",dir="/tmp") as scratch:
        env = dict(PATH="/usr/bin:/bin",HOME=scratch,TMPDIR=scratch,LC_ALL="C")
        def run(cmd,cwd):
            return subprocess.check_output(cmd,cwd=cwd,env=env,timeout=75)
        def compare(name):
            target = Path(scratch)/name
            for src in SOURCES:
                (target/src).parent.mkdir(exist_ok=True,parents=True)
                shutil.copyfile(roots[name]/"engine"/src,target/src)
            shutil.copyfile(ROOT/"test_roots.cpp",target/"test_roots.cpp")
            hashes = {f:sha256((target/f).read_bytes()).hexdigest() for f in (*SOURCES,"test_roots.cpp")}
            run(["g++",*FLAGS],target)
            output = run(["./roots"],target)
            if output != run(["./roots"],target):
                raise RuntimeError("nondeterministic result")
            return output, hashes
        with ThreadPoolExecutor(max_workers=2) as pool:
            (original, a),(current,b) = pool.map(compare,roots)
        if original != current or a == b or a[SOURCES[1]] != b[SOURCES[1]]:
            raise RuntimeError("different results or missing control")
        lines = current.splitlines()
        if len(lines)!=2013 or any(int(row.split()[0])!=i or not 0<=int(row.split()[1])<2**64
                                   for i,row in enumerate(lines)):
            raise RuntimeError("unexpected output coverage")
        result = dict(original=a,candidate=b,runner_sha256=sha256(Path(__file__).read_bytes()).hexdigest(),
                      compiler=run(["g++","--version"],scratch).decode().splitlines()[0],flags=FLAGS,
                      roots=len(lines),retained=1757,primed_edits=256,readers=8,passes_per_binary=2,
                      identical=True,trace_sha256=sha256(current).hexdigest())
    verify(result,roots)
    if args.out:
        with args.out.open("x",encoding="utf-8") as handle:
            print(json.dumps(result,sort_keys=True,indent=2),file=handle)
    print(json.dumps(result,sort_keys=True))


if __name__=="__main__":
    main()
