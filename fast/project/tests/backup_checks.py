"""Exercise the cold-copy command as a separate process on temporary files."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

PROGRAM = Path(__file__).resolve().parents[1] / "tools" / "backup.py"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def inventory(path):
    return {p.name: sha256(p.read_bytes()).hexdigest() for p in path.iterdir()}


def backup(source, destination=None, expected=None, reject=None):
    args = [sys.executable, "-I", "-B", "-S", PROGRAM, source]
    if destination is not None:
        args.extend(["--copy-to", destination])
    if expected is not None:
        args.extend(["--expect", expected])
    result = subprocess.run(args, stdin=subprocess.DEVNULL, text=True,
                            capture_output=True, timeout=15)
    if reject:
        check(result.returncode == 2 and not result.stdout and reject in result.stderr,
              "missing backup refusal for " + reject)
        return None
    check(result.returncode == 0 and not result.stderr, "copy utility failed " + result.stderr[:180])
    data = json.loads(result.stdout)
    check(data["copied"] == (destination is not None) and len(data["sha256"]) == 64, "copy status")
    if destination is not None:
        check(inventory(source) == inventory(destination) and
              (destination.stat().st_mode & 0o077) == 0 and
              all((p.stat().st_mode & 0o077) == 0 for p in destination.iterdir()),
              "published bytes or permissions")
    return data["sha256"]


def controls(root, source, selected, earlier):
    """Two publishers may race for a new destination, never replacing a peer."""
    original = inventory(source)
    occupied = root / "occupied"
    occupied.mkdir(mode=0o700)
    backup(source, occupied, selected, reject="already exists")
    check(not list(occupied.iterdir()), "overwrote empty directory")
    marker = occupied / "existing"
    marker.write_bytes(b"private-test")
    backup(source, occupied, selected, reject="already exists")
    check(marker.read_bytes() == b"private-test", "existing output changed")
    wrong = root / "wrong"
    backup(source, wrong, earlier, reject="selected recovery point")
    check(not wrong.exists(), "copy published on mismatch")
    backup(source, source / "nested", reject="separate destination")
    check(not (source / "nested").exists(), "nested copy recursion")
    # Run independently without assuming which process wins.
    destination = root / "race"
    def contender(_):
        status = subprocess.run([sys.executable, "-I", "-B", "-S", PROGRAM, source,
                                 "--copy-to", destination, "--expect", selected],
                                capture_output=True, text=True, timeout=15)
        if status.returncode == 0:
            check(json.loads(status.stdout)["sha256"] == selected, "unexpected publication")
            return "published"
        check(status.returncode == 2 and ("already exists" in status.stderr or "Store busy" in status.stderr),
              "unexpected contender outcome")
        return "refused"
    with ThreadPoolExecutor(2) as pool:
        results = sorted(pool.map(contender, range(2)))
    check(results == ["published", "refused"] and inventory(destination) == original,
          "concurrent publication")
    extra = destination / "unexpected"
    extra.write_bytes(b"fixture")
    backup(destination, reject="unexpected or missing")
    check(inventory(source) == original, "source modified by copy")
    return dict(publishers=2, published=1, refused=1, source_unchanged=True,
                occupied_empty_refused=True, occupied_nonempty_preserved=True,
                extra_file_refused=True, wrong_digest_no_copy=True, nested_copy_refused=True)
