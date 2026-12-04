"""Linux custody for the bounded ExecutionAuthority profile."""
from dataclasses import asdict
import fcntl
import json
import os
from pathlib import Path
import sqlite3
import stat
import tempfile

from .audit_policy import Reason
from .execution_evidence import ExecutionAuthority, Grant, MAX_RECEIPT, digest, encode
from .linux_sources import open_root

MAX_EVENTS = 1024
MAX_EVENT_BYTES = 2 * MAX_RECEIPT + 8192
GENESIS = "0" * 64


class CustodyError(RuntimeError):
    pass


def private_directory(path):
    fd = open_root(path)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise CustodyError("custody needs a dedicated owner-only directory")
        return os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
    finally:
        os.close(fd)


def check_file(fd):
    st = os.fstat(fd)
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise CustodyError("unsafe custody file")


def open_custody(directory, name, flags):
    fd = os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        check_file(fd)
    except BaseException:
        os.close(fd)
        raise
    return fd


class PersistentExecutionAuthority(ExecutionAuthority):
    """Each authority has an exclusive supervisor and a separately retained cursor."""

    def __init__(self, root, storage, witness, *, initialize=False):
        super().__init__(root)
        self._storage = self._witness = self._owner_lock = self._db = None
        self._failed = True
        self._states, self._boots, self._receipts = {}, {}, {}
        try:
            self._storage = private_directory(storage)
            self._witness = private_directory(witness)
            if self.root_identity(self._storage) == self.root_identity(self._witness):
                raise CustodyError("use separate custody and witness directories")
            self._owner_lock = open_custody(self._witness, "supervisor.lock", os.O_RDWR | os.O_CREAT)
            fcntl.flock(self._owner_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            db_dir = f"/proc/self/fd/{self._storage}"
            flags = os.O_RDWR | (os.O_CREAT | os.O_EXCL if initialize else 0)
            with os.fdopen(open_custody(self._storage, "events.sqlite", flags), "rb"):
                pass
            self._db = sqlite3.connect(f"{db_dir}/events.sqlite", isolation_level=None,
                                       check_same_thread=False, timeout=0)
            if self._db.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                raise CustodyError("rollback journal unavailable")
            self._db.execute("PRAGMA synchronous=EXTRA")
            self._db.execute("PRAGMA trusted_schema=OFF")
            self._db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_EVENT_BYTES)
            self._seq, self._head = 0, GENESIS
            machine = digest(Path("/etc/machine-id").read_bytes())
            self._binding = dict(machine=machine, root=list(self.identity), uid=os.geteuid())
            if initialize:
                self._db.execute("CREATE TABLE events (seq INTEGER PRIMARY KEY, head TEXT, body BLOB)")
                os.fsync(self._storage)
                self._commit(dict(kind="authority", identity=self.observer, boot=self.boot,
                                  binding=self._binding))
            else:
                self._restore()
            self._failed = False
            for run, state in tuple(self._states.items()):
                if state == "CONSUMED":
                    self._commit(dict(kind="recovered", run=run, boot=self.boot))
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_):
        with self.lock:
            super().__exit__()
            if self._db is not None:
                self._db.close()
                self._db = None
            for attr in ("_storage", "_witness", "_owner_lock"):
                fd = getattr(self, attr)
                if fd is not None:
                    setattr(self, attr, None)
                    os.close(fd)

    def _anchor(self):
        with os.fdopen(open_custody(self._witness, "cursor.json", os.O_RDONLY), "rb") as handle:
            data = handle.read(513)
        if not 0 < len(data) <= 512:
            raise CustodyError("invalid witness")
        return json.loads(data)

    def _write_anchor(self):
        with tempfile.NamedTemporaryFile(dir=f"/proc/self/fd/{self._witness}",
                                         prefix=".cursor-", delete=False) as stage:
            try:
                stage.write(encode(dict(seq=self._seq, head=self._head, authority=self.observer)))
                stage.flush()
                os.fsync(stage.fileno())
                os.replace(Path(stage.name).name, "cursor.json",
                           src_dir_fd=self._witness, dst_dir_fd=self._witness)
                os.fsync(self._witness)
            finally:
                try:
                    os.unlink(Path(stage.name).name, dir_fd=self._witness)
                except FileNotFoundError:
                    pass

    def _restore(self):
        anchor = self._anchor()
        if (type(anchor.get("seq")) is not int or not 1 <= anchor["seq"] <= MAX_EVENTS
                or set(anchor) != {"seq", "head", "authority"}):
            raise CustodyError("invalid witness")
        for seq, head, body in self._db.execute("SELECT seq, head, body FROM events ORDER BY seq"):
            if (seq != self._seq + 1 or seq > min(MAX_EVENTS, anchor["seq"] + 1)
                    or digest(bytes.fromhex(self._head) + body) != head):
                raise CustodyError("invalid custody chain")
            self._seq, self._head = seq, head
            self._apply(json.loads(body))
            if seq == anchor["seq"] and (head != anchor["head"] or self.observer != anchor["authority"]):
                raise CustodyError("custody diverged from retained witness")
        if self._seq < anchor["seq"]:
            raise CustodyError("custody is older than retained witness")
        if self._seq > anchor["seq"]:
            # One committed transaction may precede publication of the cursor.
            self._write_anchor()

    def _commit(self, event):
        if self._db is None:
            raise CustodyError("custody closed")
        seq = self._seq + 1
        raw = encode(event)
        pending = sum(state == "CONSUMED" for state in self._states.values())
        pending += (event["kind"] == "consume") - (event["kind"] in ("seal", "recovered"))
        if seq + pending > MAX_EVENTS or len(raw) >= MAX_EVENT_BYTES:
            raise CustodyError("custody limit reached")
        head = digest(bytes.fromhex(self._head) + raw)
        try:
            self._db.execute("BEGIN IMMEDIATE")
            self._db.execute("INSERT INTO events VALUES (?, ?, ?)", (seq, head, raw))
            self._db.execute("COMMIT")
            self._seq, self._head = seq, head
            self._apply(event)
            self._write_anchor()
        except BaseException:
            self._failed = True
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _apply(self, event):
        kind = event["kind"]
        if kind == "authority":
            if self._seq != 1 or self._binding != event["binding"]:
                raise CustodyError("authority binding mismatch")
            self.observer = event["identity"]
            return
        if kind == "grant":
            item = event["grant"]
            grant = Grant(**{**item, "invocations": tuple(map(tuple, item["invocations"])),
                             "tests": tuple(item["tests"]), "paths": tuple(item["paths"])})
            if grant.run in self.grants:
                raise CustodyError("duplicate grant")
            self.grants[grant.run] = grant
            self._boots[grant.run] = event["boot"]
            self._states[grant.run] = "AUTHORIZED"
            return
        run = event["run"]
        state = self._states[run]
        if kind == "revoke":
            self.revoked.add(run)
        elif kind == "consume" and state == "AUTHORIZED":
            self.claimed.add(run)
            self._states[run] = "CONSUMED"
        elif kind == "recovered" and state == "CONSUMED":
            self._states[run] = "INDETERMINATE"
        elif kind == "seal" and state == "CONSUMED":
            raw = bytes.fromhex(event["receipt"])
            self._receipts[run] = raw
            self.anchors[run] = digest(raw)
            self._states[run] = "SEALED"
        else:
            raise CustodyError("invalid custody transition")

    def _usable(self):
        if self._failed or self._db is None:
            raise CustodyError("custody unavailable")

    def authorize(self, *args, **kwargs):
        with self.lock:
            self._usable()
            grant = super().authorize(*args, **kwargs)
            del self.grants[grant.run]
            self._commit(dict(kind="grant", grant=asdict(grant), boot=self.boot))
            return grant

    def _status(self, grant):
        if self._failed or self._db is None:
            return Reason.VERIFIER_UNAVAILABLE
        reason = super()._status(grant)
        if reason is None and self._boots[grant.run] != self.boot:
            return Reason.STALE_EVIDENCE
        return reason

    def _consume(self, grant):
        self._commit(dict(kind="consume", run=grant.run, boot=self.boot))

    def _seal(self, grant, raw_receipt, seal):
        self._usable()
        self._commit(dict(kind="seal", run=grant.run, receipt=raw_receipt.hex()))

    def revoke(self, run):
        with self.lock:
            self._usable()
            if run not in self.grants:
                raise ValueError("unknown run")
            if run not in self.revoked:
                self._commit(dict(kind="revoke", run=run, boot=self.boot))

    def history(self, run):
        """Return historical custody without granting present verification authority."""
        with self.lock:
            self._usable()
            return dict(grant=self.grants[run], state=self._states[run],
                        receipt=self._receipts.get(run), revoked=run in self.revoked,
                        boot=self._boots[run], current_status=self._status(self.grants[run]))
