"""Inspect or copy a stopped VeriFork store without replacing any destination."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, ExitStack
import ctypes
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

FORMAT = "verifork-cold-v1"
LEASE = "verifork.supervisor.lock"
LIMITS = {LEASE: 0, "verifork.supervisor.json": 4096, "verifork.wal": 32 << 20, "verifork.sb": 1024}
FORBIDDEN = 0o022


def fingerprint(files):
    decision, journal, block = (files[key] for key in
                                ("verifork.supervisor.json", "verifork.wal", "verifork.sb"))
    lines = decision.split(b"\n")
    require(len(lines) == 3 and lines[2] == b"" and sha256(lines[1]).hexdigest().encode() == lines[0],
            "supervisor envelope mismatch")
    data = json.loads(lines[1])
    require(data["Format"] == 1 and data["Pending"] == "", "unsettled supervisor decision")
    require(data["Head"]["Size"] == len(journal) and data["Head"]["SHA256"] == sha256(journal).hexdigest()
            and len(block) > 0, "journal boundary mismatch")
    # The daemon independently checks every seal and replays the state.
    parts = [FORMAT, *(sha256(raw).hexdigest() for raw in (decision, journal, block)), ""]
    return sha256("\n".join(parts).encode("ascii")).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical(path):
    resolved = Path(path).resolve(strict=True)
    require(resolved == Path(os.path.abspath(path)), "use a physical path without symbolic links")
    return resolved


def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_nlink,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def locked_source(path):
    """Use the application's lock order and fail immediately on a live store."""
    with ExitStack() as stack:
        def opened(target, flags):
            fd = os.open(target, flags | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, fd)
            return fd

        directory = opened(path, os.O_RDONLY | os.O_DIRECTORY)
        require(os.fstat(directory).st_mode & 0o077 == 0, "source must be a private directory")
        fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(set(os.listdir(directory)) == set(LIMITS), "unexpected or missing store entries")
        files = {}
        for name, cap in LIMITS.items():
            fd = opened(path / name, os.O_RDONLY | os.O_NONBLOCK)
            info = os.fstat(fd)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= cap
                    and info.st_mode & FORBIDDEN == 0, "invalid source file")
            if name == LEASE:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            files[name] = (fd, stamp(info))

        def read():
            current = os.stat(path, follow_symlinks=False)
            require(os.path.samestat(os.fstat(directory), current) and current.st_mode & 0o077 == 0
                    and set(os.listdir(directory)) == set(LIMITS), "source directory changed")
            result = {}
            for name, (fd, original) in files.items():
                size = original[3]
                with os.fdopen(os.dup(fd), "rb") as stream:
                    stream.seek(0)
                    raw = stream.read(size + 1)
                require(len(raw) == size and stamp(os.fstat(fd)) == original and
                        stamp(os.stat(path / name, follow_symlinks=False)) == original, "source changed")
                result[name] = raw
            return result
        yield read


def publish(source, destination):
    """Publish only a complete directory. Refuse occupied names, even empty ones."""
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    require(rename is not None, "Linux renameat2 required")
    rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def inspect_or_copy(source, destination=None, expected=None):
    source = canonical(source)
    if expected is not None:
        require(len(expected) == 64 and all(c in "0123456789abcdef" for c in expected),
                "expected a lowercase SHA-256 digest")
    with locked_source(source) as read:
        captured = read()
        digest = fingerprint(captured)
        require(expected is None or digest == expected, "selected recovery point mismatch")
        if destination is not None:
            destination = Path(destination)
            parent = canonical(destination.parent)
            require(destination.name not in ("", ".", "..") and parent != source
                    and source not in parent.parents, "choose a separate destination")
            destination = parent / destination.name
            with tempfile.TemporaryDirectory(prefix=".cold-copy-", dir=parent) as tmp:
                stage = Path(tmp) / "complete"
                stage.mkdir(mode=0o700)
                for name, data in captured.items():
                    fd = os.open(stage / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        require(stream.write(data) == len(data), "short write")
                        stream.flush()
                        os.fsync(fd)
                sync_directory(stage)
                require(all((stage / name).read_bytes() == raw for name, raw in captured.items()),
                        "copy verification failed")
                require(read() == captured, "source changed before publication")
                publish(stage, destination)
                sync_directory(parent)
        else:
            require(read() == captured, "source changed during inspection")
    return {"format": FORMAT, "sha256": digest, "bytes": {k: len(v) for k,v in captured.items()},
            "copied": destination is not None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--copy-to", type=Path, help="new directory beneath an existing trusted parent")
    parser.add_argument("--expect", help="digest from an independent backup record")
    args = parser.parse_args()
    try:
        print(json.dumps(inspect_or_copy(args.source, args.copy_to, args.expect), sort_keys=True))
    except BlockingIOError:
        parser.exit(2, "Store busy. Stop both writers and readers before copying.\n")
    except FileExistsError:
        parser.exit(2, "Destination already exists. Nothing was replaced.\n")
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        # Emit neither contents nor path details from an untrusted source.
        issue = str(error) if type(error) is ValueError else "cannot verify or publish this store"
        parser.exit(2, f"Backup stopped. {issue}. Inspect both paths before retrying.\n")


if __name__ == "__main__":
    main()
