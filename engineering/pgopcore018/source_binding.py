"""Capture the complete flat fixture and bind the read-only worker mount."""
import os
from pathlib import Path
import stat
import subprocess
from uuid import uuid4

from pgopcore.linux_sources import open_root
from session_ledger import MAX_CONTENT, canonical, decode, digest, flat, identity

BASE = Path("/var/tmp/pgop018-fixtures-001")
WORKER = Path("/usr/local/libexec/pgop018-worker")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}
ARTIFACTS = {"result.zip", "copy.zip"}
FIXTURE_BYTES = 2**20


def file_stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_size, info.st_ctime_ns, info.st_mtime_ns]


def directory_capture(path, permitted, *, readonly=False):
    root = open_root(path)
    try:
        descriptor = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=root)
        try:
            start = os.fstat(descriptor)
            if start.st_uid != os.getuid() or start.st_mode & (0o222 if readonly else 0o022):
                raise ValueError("unprotected fixture directory")
            files = {}
            data = {}
            for name in sorted(os.listdir(descriptor)):
                if not flat(name) or name not in permitted:
                    raise ValueError("fixture inventory differs from authorization")
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=descriptor)
                with os.fdopen(fd, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    limit = FIXTURE_BYTES if name in ARTIFACTS else MAX_CONTENT
                    forbidden_mode = 0o222 if readonly else 0o022
                    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                            or info.st_uid != os.getuid() or info.st_size > limit
                            or info.st_mode & forbidden_mode):
                        raise ValueError("unsafe fixture member")
                    raw = handle.read(limit + 1)
                    stamp = file_stamp(info)
                    if (len(raw) != info.st_size or file_stamp(os.fstat(handle.fileno())) != stamp
                            or file_stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) != stamp):
                        raise ValueError("fixture changed while acquiring member")
                    files[name] = dict(sha256=digest(raw), identity=stamp)
                    data[name] = raw
            current = open_root(path)
            try:
                if file_stamp(os.fstat(current)) != file_stamp(start):
                    raise ValueError("fixture directory changed while acquiring inventory")
                for name, binding in files.items():
                    if file_stamp(os.stat(name, dir_fd=descriptor, follow_symlinks=False)) != binding["identity"]:
                        raise ValueError("fixture changed while acquiring inventory")
            finally:
                os.close(current)
        finally:
            os.close(descriptor)
    finally:
        os.close(root)
    return dict(directory=file_stamp(start), files=files), data


def file_hashes(capture):
    return {name: member["sha256"] for name, member in capture["files"].items()}


def public_state(work, spec):
    return file_hashes(directory_capture(work, set(spec["files"]) | ARTIFACTS)[0])


def validate_base():
    fd = open_root(BASE)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("unprotected worker staging base")
    finally:
        os.close(fd)


def write_sources(path, data, *, public):
    path.mkdir(mode=0o755 if public else 0o700)
    for name, raw in data.items():
        destination = path / name
        with destination.open("xb") as handle:
            handle.write(raw)
        destination.chmod(0o444 if public else 0o400)
    path.chmod(0o555 if public else 0o500)


def seal_capture(work, spec, snapshot):
    validate_base()
    origin, data = directory_capture(work, set(spec["files"]) | ARTIFACTS)
    sources = {name: raw for name, raw in data.items() if name.endswith(".py")}
    if "solution.py" not in sources:
        raise ValueError("missing execution entry point")
    stage = BASE / uuid4().hex
    write_sources(snapshot, sources, public=False)
    write_sources(stage, sources, public=True)
    execution, _ = directory_capture(stage, sources.keys(), readonly=True)
    if directory_capture(work, set(spec["files"]) | ARTIFACTS)[0] != origin:
        raise ValueError("fixture changed before worker admission")
    return dict(origin=origin, stage=stage.name, execution=execution)


def stage_path(capture):
    name = capture["stage"]
    if type(name) is not str or len(name) != 32 or any(c not in "0123456789abcdef" for c in name):
        raise ValueError("invalid worker stage name")
    validate_base()
    return BASE / name


def confirm_capture(capture):
    stage = stage_path(capture)
    expected = capture["execution"]
    if directory_capture(stage, expected["files"].keys(), readonly=True)[0] != expected:
        raise ValueError("actual execution mount differs")
    return stage


def worker_identity():
    fd = os.open(WORKER, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        raw = handle.read(16385)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or len(raw) != info.st_size or info.st_size > 16384
                or file_stamp(os.fstat(handle.fileno())) != file_stamp(info)
                or file_stamp(WORKER.lstat()) != file_stamp(info)):
            raise ValueError("worker entry point differs")
        return dict(path=str(WORKER), sha256=digest(raw), identity=file_stamp(info), uid=997)


def run_case(capture, executor, param):
    stage = confirm_capture(capture)
    if worker_identity() != executor:
        raise ValueError("worker identity changed before execution")
    proc = subprocess.run(["/usr/bin/sudo", "-n", "-u", "pgop018-agent", str(WORKER)],
                          input=canonical(dict(fixture=stage.name, input=param)),
                          capture_output=True, timeout=8, env=ENV)
    confirm_capture(capture)
    if worker_identity() != executor:
        raise ValueError("worker identity changed during execution")
    if proc.returncode or len(proc.stdout) > 16384:
        return dict(state="worker_boundary_failed", worker_exit=proc.returncode)
    row = decode(proc.stdout)
    if type(row.get("uid")) is not int or row["uid"] != executor["uid"]:
        return dict(state="worker_boundary_failed")
    return row


def observed_case(capture, executor, case, index):
    param, expected = case
    row = run_case(capture, executor, param)
    actual = row.pop("actual", None)
    return dict(id=f"test-{index + 1}",
                passed=row["state"] == "exited" and canonical(actual) == canonical(expected),
                actual_sha256=identity(actual) if row["state"] == "exited" else None,
                execution_sha256=identity(capture["execution"]), **row)
