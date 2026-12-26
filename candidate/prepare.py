"""Recreate the measured, opt-in VeriFork source tree from the pinned baseline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "projects" / "VeriFork"
INVENTORY = "evidence/inputs.json"
ORIGINAL = "89348d0ebd13ac13dca108d646be452e0a7207288214351f2cbf357c4b7354da"
CANDIDATE = "e1898428455fbd866378bd5af5731a70dc5b956ed15fb9c13ff8cbd1fb4656a6"
EXTRAS = {
    "loopback.py": "88a6f7eda02a6c93d73819c569cec296ef21951ed6228fde5202c03df7f3d6c2",
    "loopback_plan.json": "f7437865b8b00915ae44e5dd328f1792ce80e3a41c6f43a1f12832dd2e3d93d4",
    "LICENSE": "aff45ef231a87e2c19572d2fcdb77566c6432424df2b4ff886e2b61fcd912546",
}


def digest(data):
    return sha256(data).hexdigest()


def pinned(root, name, expected):
    path = root / name
    if path.is_symlink() or root not in path.resolve().parents:
        raise ValueError(f"unexpected link in {name}")
    data = path.read_bytes()
    if digest(data) != expected:
        raise ValueError(f"unexpected bytes for {name}")
    return data


def prepare(root):
    root = root.resolve(strict=True)
    inputs = json.loads(pinned(root, INVENTORY, ORIGINAL))
    files = {name: pinned(root, name, wanted) for name, wanted in {**inputs, **EXTRAS}.items()}

    def replace(name, original, replacement):
        if files[name].count(original.encode()) != 1:
            raise ValueError(f"unexpected patch context in {name}")
        files[name] = files[name].replace(original.encode(), replacement.encode())

    api = "controlplane/internal/api/"
    cli = "controlplane/cmd/veriforkd/main.go"
    replace(cli, "\tflag.Parse()", '\tcoalesce := flag.Bool("coalesce-steps", false, "share overlapping authenticated supervised requests for the same step ID")\n\tflag.Parse()\n\tif *coalesce && *mode == "" {\n\t\tlog.Fatal("coalescing requires supervision")\n\t}')
    replace(cli, "Supervision: policy,", "Supervision: policy,\n\t\tCoalesceSteps: *coalesce,")
    replace(api+"server.go","type ServerConfig struct {","type ServerConfig struct {\n\tCoalesceSteps bool")
    replace(api+"server.go","guard *guard","guard *guard\n\tsteps stepGroup")
    replace(api+"supervised.go", """\ts.mu.Lock()
\treceipt, changed, err := s.supervisedStepLocked(req.RequestID)
\tif err == nil && changed {
\t\ts.broadcast(s.snapshotLocked())
\t}
\ts.mu.Unlock()""", "\treceipt, err := s.namedStep(r.Context(), req.RequestID)")
    replace("tests/integration.py",'args=[str(binary),"-supervision",mode,','args=[str(binary),"-coalesce-steps","-supervision",mode,')
    inputs[api+"coalescing.go"] = ""
    files[api+"coalescing.go"] = (HERE / "coalescing.go").read_bytes()
    inventory = {name: digest(files[name]) for name in inputs}
    files[INVENTORY] = (json.dumps(inventory, indent=2, sort_keys=True) + "\n").encode()
    if digest(files[INVENTORY]) != CANDIDATE:
        raise ValueError("reconstructed input hashes differ from the measured candidate")
    return files


def materialize(files, dest):
    dest.mkdir()
    for name, data in files.items():
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(data)


def compare(files, root):
    members = {p.relative_to(root).as_posix() for p in root.rglob("*") if not p.is_dir() or p.is_symlink()}
    if members != set(files) or root.is_symlink():
        raise ValueError("unexpected project file set")
    for name, data in files.items():
        pinned(root, name, digest(data))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--project", type=Path, default=BASE)
    cli.add_argument("--out", type=Path, help="new directory for a disposable source tree")
    args = cli.parse_args()
    files = prepare(args.project)
    if args.out is not None:
        if args.project.resolve() in args.out.resolve().parents or HERE in args.out.resolve().parents:
            cli.error("choose an output directory outside the input projects")
        materialize(files, args.out)
        compare(files, args.out.resolve())
    print("PASS reconstructed", len(json.loads(files[INVENTORY])), "inputs", CANDIDATE)
