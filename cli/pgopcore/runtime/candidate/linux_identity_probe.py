"""Inspect Linux file identity relative to a caller-owned directory descriptor.

Engineering probe for PGOPCore 014 on Linux x86-64. It never opens file data.
"""
import argparse
import ctypes
from functools import cache
import json
import os
import platform
import stat
import sys


class OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


@cache
def _openat2_syscall():
    """Configure the process ABI lazily. ctypes keeps errno thread-local."""
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.restype = ctypes.c_long
    syscall.argtypes = [ctypes.c_long, ctypes.c_int, ctypes.c_char_p, ctypes.POINTER(OpenHow), ctypes.c_size_t]
    return syscall


def open_identity(root_fd, relative_name):
    """Return an O_PATH fd. The caller must close it."""
    if sys.platform != "linux" or platform.machine() != "x86_64" or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise NotImplementedError("requires Linux x86-64")
    if not stat.S_ISDIR(os.fstat(root_fd).st_mode):
        raise ValueError("root descriptor must name a directory")
    if not isinstance(relative_name, str) or "\0" in relative_name:
        raise ValueError("invalid relative name")
    if any(part in ("", ".", "..") for part in relative_name.split("/")):
        raise ValueError("expected relative components")
    # Linux UAPI openat2.h. NO_XDEV also rejects bind mounts on the same device.
    no_xdev, no_magiclinks, no_symlinks, beneath = 0x01, 0x02, 0x04, 0x08
    how = OpenHow(os.O_PATH | os.O_CLOEXEC, 0, no_xdev | no_magiclinks | no_symlinks | beneath)
    syscall = _openat2_syscall()
    # __NR_openat2 in asm/unistd_64.h for the single ABI admitted above.
    fd = syscall(437, root_fd, os.fsencode(relative_name), ctypes.byref(how), ctypes.sizeof(how))
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    try:
        file_identity(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


def file_identity(fd):
    metadata = os.fstat(fd)
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError("expected a regular file with a single link")
    return {
        "device": metadata.st_dev,
        "inode": metadata.st_ino,
        "size": metadata.st_size,
        "mtime_ns": metadata.st_mtime_ns,
        "ctime_ns": metadata.st_ctime_ns,
    }


def inspect_identity(root_fd, relative_name):
    fd = open_identity(root_fd, relative_name)
    try:
        return file_identity(fd)
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relative_name")
    args = parser.parse_args()
    root_fd = os.open(".", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        print(json.dumps(inspect_identity(root_fd, args.relative_name)))
    finally:
        os.close(root_fd)


if __name__ == "__main__":
    main()
