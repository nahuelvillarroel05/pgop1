"""Resolve user spelling without weakening the handle-relative NTFS backend."""

import os
from pathlib import PureWindowsPath
import re

from .runtime.candidate import selection_contract_v1 as contract
from .runtime.candidate import windows_safe_io_v2 as io


def path_parts(raw, *, current_directory=False):
    if not isinstance(raw, str) or not raw or len(raw) > 1024:
        raise io.SafeIOError("UNSAFE_PATH")
    if re.match(r"^[A-Za-z]:[/\\]", raw):
        return io.absolute(raw)

    # A single leading dot is the only accepted navigation component.
    parts = re.split(r"[/\\]", raw)
    if raw == "." and current_directory:
        parts = []
    elif parts[0] == ".":
        parts = parts[1:]
    parts = [io.component(part) for part in parts]
    drive, cwd = io.absolute(os.getcwd())
    return drive, cwd + parts


def canonical(drive, parts):
    path = str(PureWindowsPath(drive.upper(), *parts))
    if len(path) > 1024:
        raise io.SafeIOError("UNSAFE_PATH")
    return path


def protected_name(name):
    return contract.name_reason(name, directory=True) in {"PROTECTED_NAME", "GENERATED_DIRECTORY"}


def excluded_name(name, *, directory=False):
    return contract.name_reason(name, directory=directory) is not None


