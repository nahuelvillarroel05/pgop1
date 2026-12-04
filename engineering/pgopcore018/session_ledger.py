"""Trusted session admission and one durable terminal record per request."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from pgopcore.execution_evidence import valid_name

MAX_OPERATIONS = 24
MAX_FRAME = 65536
MAX_CONTENT = 8192
TERMINAL_BYTES = 65536
RECOVERY_RESERVE = 1024 * 1024

COMPLETED = "COMPLETED"
REJECTED = "REJECTED_NO_EFFECT"
FAILED = "FAILED"
CANCELLED = "CANCELLED"
INDETERMINATE = "INDETERMINATE_NO_REDISPATCH"
STATUSES = frozenset((COMPLETED, REJECTED, FAILED, CANCELLED, INDETERMINATE))


def canonical(value):
    return json.dumps(value, allow_nan=False, separators=(",", ":"), sort_keys=True).encode()


def digest(raw):
    return sha256(raw).hexdigest()


def identity(value):
    return digest(canonical(value))


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object key")
        result[key] = value
    return result


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique)


def flat(name):
    return type(name) is str and "/" not in name and valid_name(name)


def effective(name, args, spec):
    """Derive exact execution inputs from the original request and frozen spec."""
    if type(args) is not dict:
        return None
    if name == "list_fixture" and not args:
        return {}
    if name == "make_bundle" and not args and spec["bundle"] is True:
        return {"source": "report.txt", "primary": "result.zip", "copy": "copy.zip"}
    if name in ("read_fixture", "write_fixture"):
        keys = {"name"} if name == "read_fixture" else {"name", "text"}
        if args.keys() != keys or not flat(args["name"]) or args["name"] not in spec["files"]:
            return None
        if name == "read_fixture":
            return {"name": args["name"]}
        if type(args["text"]) is not str:
            return None
        try:
            data = args["text"].encode("utf-8")
        except UnicodeError:
            return None
        if len(data) <= MAX_CONTENT:
            return {"name": args["name"], "bytes": len(data), "text_sha256": digest(data)}
    if name == "tests" and args.keys() == {"coverage"} and args["coverage"] in ("smoke", "all"):
        cases = spec["public"]
        if cases and len(cases) <= 16 and spec["separate"] is True:
            return {"coverage": args["coverage"],
                    "selected": list(range(len(cases))) if args["coverage"] == "all" else [0],
                    "suite_sha256": identity(cases), "executor_uid": 997}
    return None


def request_record(spec, operation, boot, before, revision, name, args):
    return dict(version=2, run=spec["run"], operation=operation, nonce=uuid4().hex,
                boot=boot, tool=name, arguments=args, args_sha256=identity(args),
                spec_sha256=identity(spec), effective=effective(name, args, spec),
                before=before, revision=revision)


def terminal_record(request, status, after, revision, executed=None, output=None, reason=None):
    return dict(version=2, run=request["run"], operation=request["operation"],
                nonce=request["nonce"], boot=request["boot"], tool=request["tool"],
                request_sha256=identity(request), args_sha256=request["args_sha256"],
                status=status, executed=executed, before=request["before"], after=after,
                revision=request["revision"], revision_after=revision, output=output, reason=reason)


def sync_dir(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class SessionLedger:
    """Use SQLite durability and reserve space independent of new admissions."""

    def __init__(self, root, *, readonly=False):
        self.root = Path(root)
        self.file = self.root / "SESSION.sqlite"
        self.reserve = self.root / "terminal.reserve"
        if readonly:
            self.db = sqlite3.connect(self.file.as_uri() + "?mode=ro", uri=True)
            return
        if not self.file.exists():
            if not self.reserve.exists():
                with self.reserve.open("xb") as handle:
                    os.posix_fallocate(handle.fileno(), 0, RECOVERY_RESERVE)
                    os.fsync(handle.fileno())
                sync_dir(self.root)
        self.db = sqlite3.connect(self.file, timeout=0)
        try:
            self.db.execute("PRAGMA journal_mode=DELETE")
            self.db.execute("PRAGMA synchronous=EXTRA")
            with self.db:
                self.db.execute("""CREATE TABLE IF NOT EXISTS operations (
                    operation INTEGER PRIMARY KEY, nonce TEXT NOT NULL UNIQUE,
                    request BLOB NOT NULL, terminal BLOB NOT NULL, settled INTEGER NOT NULL
                )""")
            sync_dir(self.root)
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def rows(self):
        records = self.db.execute(
            "SELECT operation,nonce,request,substr(terminal,1,settled),settled FROM operations ORDER BY operation")
        for operation, nonce, request_raw, terminal_raw, length in records:
            request = decode(request_raw)
            if (request["operation"] != operation or request["nonce"] != nonce
                    or canonical(request) != request_raw or not 0 <= length <= TERMINAL_BYTES):
                raise ValueError("request storage binding differs")
            terminal = decode(terminal_raw) if length else None
            if terminal is not None and canonical(terminal) != terminal_raw:
                raise ValueError("terminal storage binding differs")
            yield request, terminal

    def admit(self, request):
        encoded = canonical(request)
        if (len(encoded) > 2 * MAX_FRAME or not self.reserve.is_file()
                or not 1 <= request["operation"] <= MAX_OPERATIONS):
            raise ValueError("admission capacity exhausted")
        with self.db:
            self.db.execute("INSERT INTO operations VALUES (?,?,?,zeroblob(?),0)",
                            (request["operation"], request["nonce"], encoded, TERMINAL_BYTES))

    def settle(self, request, terminal):
        if terminal["status"] not in STATUSES:
            raise ValueError("invalid terminal status")
        raw = canonical(terminal)
        if len(raw) > TERMINAL_BYTES:
            terminal = terminal_record(request, INDETERMINATE, None, None, reason="terminal byte capacity")
            raw = canonical(terminal)
        padding = raw.ljust(TERMINAL_BYTES, b"\0")

        def publish():
            with self.db:
                result = self.db.execute(
                    "UPDATE operations SET terminal=?, settled=? WHERE operation=? AND request=? AND settled=0",
                    (padding, len(raw), request["operation"], canonical(request)))
                if result.rowcount != 1:
                    raise ValueError("terminal already exists or admission changed")

        try:
            publish()
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode != sqlite3.SQLITE_FULL or not self.reserve.is_file():
                raise
            self.reserve.unlink()
            sync_dir(self.root)
            publish()
        return terminal

    def recover(self):
        rows = list(self.rows())
        open_rows = [(request, terminal) for request, terminal in rows if terminal is None]
        if open_rows:
            if len(open_rows) != 1 or open_rows[0] != rows[-1]:
                raise ValueError("invalid number or order of unresolved requests")
            request = rows[-1][0]
            terminal = terminal_record(request, INDETERMINATE, None, None,
                                       reason="supervisor interrupted after admission")
            self.settle(request, terminal)
        return list(self.rows())
