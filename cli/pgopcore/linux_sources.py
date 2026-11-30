"""Public verifier source grants issued by the Linux session owner."""
import os
from pathlib import Path

from . import workspace as ws
from .linux_code import CodeBinding
from .source_guard import guard
from .source_paths import protected_name
from .runtime.candidate.linux_capture import LinuxCaptureSession

PROFILE = "linux-x86_64-ext4-openat2-v1"


def open_root(path):
    path = Path(path).absolute()
    home = Path.home()
    if (path == Path("/") or path in (home, *home.parents) or
            any(part in (".", "..") or protected_name(part) for part in path.parts[1:])):
        raise ValueError("ROOT_NOT_ALLOWED")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        # f_type alone cannot distinguish ext2, ext3 and ext4.
        fdinfo = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
        mount_id = next((line.split()[1] for line in fdinfo if line.startswith("mnt_id:")), None)
        mounts = Path("/proc/self/mountinfo").read_text().splitlines()
        filesystems = [line.split(" - ", 1)[1].split()[0] for line in mounts
                       if line.split(" ", 1)[0] == mount_id]
        if filesystems != ["ext4"]:
            raise ValueError("UNSUPPORTED_LINUX_FILESYSTEM")
        return fd
    except BaseException:
        os.close(fd)
        raise


class LinuxSources:
    def __init__(self, root, names):
        self.path = str(Path(root).absolute())
        self.rows = {}
        self.revision = 0
        self.value = {"scan": {"partial": True}}
        fd = open_root(self.path)
        try:
            st = os.fstat(fd)
            self.identity = (st.st_dev, st.st_ino)
            self.captures = LinuxCaptureSession(fd)
        finally:
            os.close(fd)
        try:
            self.code = CodeBinding()
            for name in names:
                self.grant(name)
        except BaseException:
            self.close()
            raise

    def check_root(self):
        fd = open_root(self.path)
        try:
            st = os.fstat(fd)
            if (st.st_dev,st.st_ino) != self.identity:
                raise ValueError("SESSION_AUTHORITY_CHANGED")
        finally:
            os.close(fd)

    def grant(self, path):
        self.check_root()
        if path in self.rows or len(self.rows)>=256 or not path.endswith(".py"):
            raise ValueError("INVALID_SOURCE_SELECTION")
        fmt = ws.supported_path(self.path, path)
        token = self.captures.grant(path)
        try:
            raw, receipt = self.captures.capture(token)
            ws.validated_text(raw,fmt)
            guard(raw,path)
            self.check_root()
            self.rows[path] = dict(path=path,bytes=len(raw),sha256=receipt.sha256,
                                   identity=[receipt.device,receipt.inode], times=[token],
                                   policy="linux-ext4-text-" + ("bom" if raw.startswith(b"\xef\xbb\xbf") else "utf8"), grant=token)
            self.revision += 1
        except BaseException:
            self.captures.revoke(token)
            raise

    def read(self, row):
        self.check_root()
        raw, receipt = self.captures.capture(row["grant"])
        if receipt.sha256 != row["sha256"] or self.rows.get(row["path"]) != row:
            raise ValueError("SOURCE_CHANGED")
        self.check_root()
        return raw

    def refresh(self, path):
        self.revoke(path)
        self.grant(path)

    def revoke(self, path):
        row = self.rows.pop(path)
        self.captures.revoke(row["grant"])
        self.revision += 1

    def close(self):
        if hasattr(self, "code"):
            self.code.close()
        self.rows.clear()
        self.captures.close()
