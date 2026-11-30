"""Experimental Linux x86-64 capture. Explicit grants belong to one in-process owner."""
import hashlib
import os
import threading
import uuid
from dataclasses import dataclass

from .linux_identity_probe import file_identity, inspect_identity, open_identity


@dataclass(frozen=True)
class Receipt:
    session: str
    grant: str
    path: str
    device: int
    inode: int
    sha256: str
    size: int


class LinuxCaptureSession:
    """The owner supplies a trusted directory fd and grants individual relative names."""

    def __init__(self, root_fd, *, limit=262144):
        if type(limit) is not int or not 0 <= limit <= 262144:
            raise ValueError("invalid byte limit")
        self._root = os.dup(root_fd)
        self._limit = limit
        self._session = uuid.uuid4().hex
        self._grants = {}
        self._lock = threading.RLock()

    def grant(self, name):
        with self._lock:
            if self._root is None:
                raise ValueError("session closed")
            identity = inspect_identity(self._root, name)
            grant = uuid.uuid4().hex
            self._grants[grant] = (name, identity)
            return grant

    def revoke(self, grant):
        with self._lock:
            self._grants.pop(grant, None)

    def close(self):
        with self._lock:
            self._grants.clear()
            if self._root is not None:
                os.close(self._root)
                self._root = None

    def capture(self, grant):
        with self._lock:
            if grant not in self._grants:
                raise PermissionError("inactive grant")
            name, expected = self._grants[grant]
            pinned = open_identity(self._root, name)
        try:
            if file_identity(pinned) != expected or expected["size"] > self._limit:
                raise ValueError("stale identity or oversized capture")
            # procfs reopens the pinned regular object. No caller path is reopened for data.
            with open(f"/proc/self/fd/{pinned}", "rb", buffering=0) as source:
                if file_identity(source.fileno()) != expected:
                    raise ValueError("stale capture")
                raw = source.read(self._limit + 1)
                digest = hashlib.sha256(raw).hexdigest()
                with self._lock:
                    if grant not in self._grants:
                        raise PermissionError("inactive grant")
                    if (len(raw) != expected["size"] or file_identity(source.fileno()) != expected
                            or inspect_identity(self._root, name) != expected):
                        raise ValueError("capture changed")
                    receipt = Receipt(self._session, grant, name, expected["device"],
                                      expected["inode"], digest, len(raw))
                    return raw, receipt
        finally:
            os.close(pinned)

    def revalidate(self, receipt):
        if type(receipt) is not Receipt or receipt.session != self._session:
            raise PermissionError("foreign receipt")
        _, current = self.capture(receipt.grant)
        if current != receipt:
            raise ValueError("receipt mismatch")
        return current
