"""Run the same fault drills against the coalescing candidate in a private tree."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def need(test, msg):
    if not test:
        raise ValueError(msg)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--run", type=Path, help="Linux only. New output directory outside this release.")
    cli.add_argument("--fast",action="store_true",help="Use the second candidate with immutable root reuse")
    opts = cli.parse_args()
    project = ROOT/"candidate/project"
    baseline = ROOT/"projects/VeriFork"
    if not (ROOT/"projects").exists():
        project, baseline = ROOT/"vf-candidate/project", ROOT/"verifork"
    if opts.fast:
        project = ROOT/("fast" if (ROOT/"projects").exists() else "vf-fast")/"project"
    out = HERE/"fast" if opts.fast else HERE
    if opts.run:
        out = opts.run.resolve()
        need(sys.platform == "linux" and not out.exists() and not out.is_relative_to(ROOT),
             "choose a fresh Linux output outside the release")
        out.mkdir()
    pins = json.loads((project/"evidence/inputs.json").read_bytes())
    for path, digest in pins.items():
        need(sha256((project/path).read_bytes()).hexdigest()==digest, "input changed")
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)/"copy"
        shutil.copytree(project,folder)
        for name in ("storage","wal"):
            drill = name+"_drill.py"
            shutil.copyfile(baseline/drill,folder/drill)
            saved = out/(name+".json")
            cmd = [sys.executable,"-I","-B","-S",*(["-O"] if sys.flags.optimize else []),drill]
            if opts.run:
                subprocess.run([*cmd,"--run",str(saved)],cwd=folder,check=True,timeout=320)
            shutil.copyfile(saved,folder/"evidence"/saved.name)
            subprocess.run(cmd,cwd=folder,check=True,timeout=60)
            old=json.loads((baseline/"evidence"/saved.name).read_bytes())
            new=json.loads(saved.read_bytes())
            key="rows" if name=="wal" else "runs"
            need(old[key]==new[key],"candidate and original recovery traces differ")
    print("PASS. Same supervisor and worker recovery outcomes under concurrent request sharing.")


if __name__ == "__main__":
    main()
