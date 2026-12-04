"""Experimental Linux owner API for bounded observations of trusted recipes."""
from dataclasses import asdict, dataclass
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryFile
from threading import RLock
import time
from uuid import uuid4
from zipfile import BadZipFile, ZipFile

from .agent_session import bounded_request_frame, short_id
from .audit_policy import Reason, Verdict, diagnosis
from .linux_sources import open_root
from .runtime.candidate.linux_capture import LinuxCaptureSession
from .runtime.candidate.linux_identity_probe import inspect_identity
from .source_paths import protected_name

MAX_RECEIPT = 131072
MAX_EXPANDED_ZIP = 1048576
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TZ": "UTC"}


def digest(raw):
    return sha256(raw).hexdigest()


def encode(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def valid_name(name):
    return (isinstance(name, str) and 0 < len(name) <= 128 and name.isascii()
            and all(short_id(p) and p not in (".", "..") and not protected_name(p) for p in name.split("/")))


@dataclass(frozen=True)
class Result:
    verdict: Verdict
    observed: object = None
    reason: Reason | None = None

    def document(self):
        return dict(verdict=self.verdict, observed=self.observed,
                    diagnosis=asdict(diagnosis(self.reason)) if self.reason else None)


@dataclass(frozen=True)
class Grant:
    task: str
    run: str
    nonce: str
    authorization: str
    executor: str
    recipe: str
    source_sha256: str
    invocations: tuple
    tests: tuple
    paths: tuple
    expires_ns: int


class ExecutionAuthority:
    """The owner provisions exact recipes. Verification never dispatches a command."""

    def __init__(self, root):
        self.root = str(Path(root).absolute())
        self.fd = open_root(self.root)
        self.lock = RLock()
        self.identity = self.root_identity(self.fd)
        self.grants = {}
        self.claimed = set()
        self.anchors = {}
        self.revoked = set()
        self.observer = uuid4().hex
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.python = str(Path(sys.executable).resolve())
        self.executor = f"{os.geteuid()}:{self.python}"
        st = os.stat(self.python)
        self.python_identity = (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size)

    @staticmethod
    def root_identity(fd):
        st = os.fstat(fd)
        return (st.st_dev, st.st_ino)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        with self.lock:
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None

    def _current_root(self):
        fd = open_root(self.root)
        try:
            return self.root_identity(fd) == self.identity
        finally:
            os.close(fd)

    def authorize(self, task, recipe, source_sha256, paths, *, args=(), tests=(), ttl=900):
        """Owner-only. For suites, one authorized invocation per explicit test ID."""
        if (not short_id(task) or not valid_name(recipe) or not _digest_ok(source_sha256)
                or type(paths) is not tuple or len(paths) > 16 or not all(map(valid_name, paths))
                or len(set(paths)) != len(paths) or recipe in paths or type(args) is not tuple
                or len(args) > 8 or not all(short_id(x) for x in args) or type(tests) is not tuple
                or len(tests) > 80 or not all(short_id(x) for x in tests)
                or len(set(tests)) != len(tests) or type(ttl) is not int or not 1 <= ttl <= 3600):
            raise ValueError("invalid execution grant")
        grant = Grant(task, uuid4().hex, uuid4().hex, uuid4().hex, self.executor, recipe,
                      source_sha256, tuple((*args, t) for t in tests) if tests else (args,),
                      tests, paths, time.monotonic_ns() + ttl * 10**9)
        with self.lock:
            if self.fd is None:
                raise ValueError("authority closed")
            self.grants[grant.run] = grant
        return grant

    def revoke(self, run):
        with self.lock:
            if run not in self.grants:
                raise ValueError("unknown run")
            self.revoked.add(run)

    def _status(self, grant):
        if self.fd is None:
            return Reason.AUTHORIZATION_MISSING
        if type(grant) is not Grant or self.grants.get(grant.run) != grant:
            return Reason.IDENTITY_MISMATCH
        if grant.run in self.revoked:
            return Reason.AUTHORIZATION_REVOKED
        if time.monotonic_ns() >= grant.expires_ns:
            return Reason.STALE_EVIDENCE
        return None

    def snapshot(self, name):
        """Return a secure bounded capture, or a typed state for a registered name."""
        if not valid_name(name):
            raise ValueError("invalid observation path")
        try:
            initial = inspect_identity(self.fd, name)
        except FileNotFoundError:
            return {"state": "absent"}, None
        except (OSError, ValueError):
            return {"state": "unavailable"}, None
        capture = LinuxCaptureSession(self.fd)
        try:
            grant = capture.grant(name)
            raw, receipt = capture.capture(grant)
            if initial != inspect_identity(self.fd, name) or (
                    receipt.device, receipt.inode) != (initial["device"], initial["inode"]):
                return {"state": "unavailable"}, None
            return {"state": "present", "identity": initial, "sha256": receipt.sha256,
                    "size": receipt.size}, raw
        except (OSError, ValueError):
            return {"state": "unavailable"}, None
        finally:
            capture.close()

    def observe(self, grant, *, cancel=None, timeout=3, max_tests=None, skip=()):
        """Consume an owner grant once. Trusted lifecycle controls are never read from a claim."""
        if (type(timeout) not in (int, float) or not 0 < timeout <= 15 or
                (max_tests is not None and (type(max_tests) is not int or not 0 <= max_tests <= 80))
                or type(skip) is not tuple or not all(short_id(t) for t in skip)):
            raise ValueError("invalid observation bounds")
        with self.lock:
            if self._status(grant) is not None or grant.run in self.claimed:
                raise PermissionError("inactive or consumed execution grant")
            if not self._current_root():
                raise PermissionError("workspace identity changed")
            self._consume(grant)
            root_fd = os.dup(self.fd)
        try:
            with self.lock:
                if self.fd is None:
                    raise PermissionError("authority closed")
                source, raw = self.snapshot(grant.recipe)
                if source.get("sha256") != grant.source_sha256:
                    raise PermissionError("source identity changed")
                before = {p: self.snapshot(p)[0] for p in grant.paths}
            start = time.time_ns()
            rows = []
            for i, args in enumerate(grant.invocations[:max_tests]):
                test = grant.tests[i] if grant.tests else None
                if test in skip:
                    continue
                event = self._launch(grant, root_fd, raw, args, cancel, timeout)
                event["test"] = test
                rows.append(event)
                if event["state"] != "exited":
                    break
            with self.lock:
                if self._status(grant) is not None or not self._current_root():
                    raise PermissionError("observation invalidated before seal")
                after = {p: self.snapshot(p)[0] for p in grant.paths}
                receipt = dict(schema=1, grant=asdict(grant), observer=self.observer, boot=self.boot,
                               root=list(self.identity), executor=list(self.python_identity),
                               environment=ENV, source=source, before=before, after=after,
                               start_ns=start, finish_ns=time.time_ns(), processes=rows)
                raw_receipt = encode(receipt)
                if len(raw_receipt) > MAX_RECEIPT:
                    raise ValueError("receipt byte limit")
                seal = digest(raw_receipt)
                if not self._current_root() or self._status(grant) is not None:
                    raise PermissionError("observation invalidated at seal")
                self._seal(grant, raw_receipt, seal)
                return raw_receipt
        finally:
            os.close(root_fd)

    def _consume(self, grant):
        self.claimed.add(grant.run)

    def _seal(self, grant, raw_receipt, seal):
        self.anchors[grant.run] = seal

    def _launch(self, grant, root_fd, raw, args, cancel, timeout):
        command = [self.python, "-I", "-B", "-", *args]
        st = os.stat(self.python)
        if (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size) != self.python_identity:
            raise PermissionError("interpreter identity changed")
        with TemporaryFile() as source:
            source.write(raw)
            source.seek(0)
            started = time.monotonic_ns()
            try:
                with self.lock:
                    if self._status(grant) is not None or not self._current_root():
                        raise PermissionError("execution authorization or root changed")
                    # Dispatch is admitted at this check. A cancellation observed
                    # later is handled by the pidfd wait path.
                    if cancel is not None and cancel.is_set():
                        return dict(state="not_started_cancelled", command=command)
                    child = subprocess.Popen(command, stdin=source, stdout=subprocess.DEVNULL,
                                             stderr=subprocess.DEVNULL, env=ENV,
                                             cwd=f"/proc/self/fd/{root_fd}", start_new_session=True)
            except OSError as exc:
                return dict(state="launch_failed", command=command, errno=exc.errno)
            stop = None
            signal_delivered = False
            pidfd = None
            try:
                pidfd = os.pidfd_open(child.pid)
                while child.poll() is None:
                    with self.lock:
                        invalidated = self._status(grant) is not None
                    if invalidated:
                        stop = "revoked_or_expired"
                        break
                    if cancel is not None and cancel.is_set():
                        stop = "cancelled"
                        break
                    if time.monotonic_ns() - started >= timeout * 10**9:
                        stop = "timeout"
                        break
                    try:
                        child.wait(timeout=0.02)
                    except subprocess.TimeoutExpired:
                        pass
                if stop is not None and child.poll() is None:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                        signal_delivered = True
                    except ProcessLookupError:
                        pass
                    child.wait()
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                if pidfd is not None:
                    os.close(pidfd)
            state = "interrupted" if child.returncode < 0 else "exited"
            if signal_delivered and child.returncode == -signal.SIGKILL:
                state = stop
            return dict(state=state, command=command, pid=child.pid, exit=child.returncode,
                        started_ns=started, ended_ns=time.monotonic_ns(),
                        supervisor_signal_delivered=signal_delivered)

    def verify(self, grant, receipt, claim):
        with self.lock:
            try:
                return self._verify(grant, receipt, claim)
            except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError):
                return Result(Verdict.INSUFFICIENT, reason=Reason.VERIFIER_UNAVAILABLE)

    def _verify(self, grant, receipt, claim):
        status = self._status(grant)
        if status:
            return Result(Verdict.INSUFFICIENT, reason=status)
        if receipt is None:
            return Result(Verdict.INSUFFICIENT, reason=Reason.EXECUTION_EVIDENCE_REQUIRED)
        anchor = self.anchors.get(grant.run)
        if type(receipt) is not bytes or len(receipt) > MAX_RECEIPT or not anchor or digest(receipt) != anchor:
            return Result(Verdict.INSUFFICIENT, reason=Reason.INVALID_WITNESS)
        if not self._current_root():
            return Result(Verdict.INSUFFICIENT, reason=Reason.IDENTITY_MISMATCH)
        body = json.loads(receipt)
        if self.snapshot(grant.recipe)[0] != body["source"]:
            return Result(Verdict.INSUFFICIENT, reason=Reason.STALE_EVIDENCE)
        bounded_request_frame(claim)
        if not isinstance(claim, dict) or set(claim) != {"kind", "subject", "expected"}:
            return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
        result = self._claim(grant, body, claim)
        root_current = self._root_available()
        status = self._status(grant) or (None if root_current else Reason.IDENTITY_MISMATCH)
        return Result(Verdict.INSUFFICIENT, reason=status) if status else result

    def _claim(self, grant, body, claim):
        kind, subject, expected = (claim[k] for k in ("kind", "subject", "expected"))
        if kind in ("started", "terminated", "exit_code", "cancelled", "incomplete",
                    "tests_executed", "tests_passed", "tests_failed"):
            return _process_claim(grant, body["processes"], kind, subject, expected)
        if kind not in ("file_generated", "file_modified", "file_exists", "artifact_sha256",
                        "identical_artifacts", "zip_members", "zip_manifest"):
            return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
        if not _valid_artifact_expectation(kind, expected):
            return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
        names = subject if kind == "identical_artifacts" else [subject]
        if (type(names) is not list or len(names) != (2 if kind == "identical_artifacts" else 1)
                or any(not valid_name(p) or p not in grant.paths for p in names)):
            return Result(Verdict.INSUFFICIENT, reason=Reason.AUTHORIZATION_MISSING)
        states, blobs = [], []
        for name in names:
            current, raw = self.snapshot(name)
            if "unavailable" in (body["after"][name]["state"], current["state"]):
                return Result(Verdict.INSUFFICIENT, reason=Reason.SOURCE_UNAVAILABLE)
            if current != body["after"][name]:
                return Result(Verdict.INSUFFICIENT, reason=Reason.STALE_EVIDENCE)
            states.append(current)
            blobs.append(raw)
        present = blobs[0] is not None
        old = body["before"][names[0]]
        if kind in ("file_generated", "file_modified") and old["state"] == "unavailable":
            return Result(Verdict.INSUFFICIENT, reason=Reason.OBSERVATION_INCOMPLETE)
        if kind == "file_exists":
            return _equal(present, expected)
        if kind == "file_generated":
            return _equal(old["state"] == "absent" and present, expected)
        if kind == "file_modified":
            return _equal(old["state"] == "present" and present and old["sha256"] != states[0]["sha256"], expected)
        if kind == "identical_artifacts":
            return _equal(None not in blobs and blobs[0] == blobs[1], expected)
        if not present:
            return Result(Verdict.CONTRADICTED, reason=Reason.SOURCE_UNAVAILABLE)
        if kind == "artifact_sha256":
            return _equal(states[0]["sha256"], expected)
        return _zip_claim(blobs[0], kind, expected)

    def task_completion(self, grant, receipt, criteria):
        """Owner supplies explicit acceptance criteria and receives an itemized conjunction."""
        with self.lock:
            if (not isinstance(criteria, dict) or not 1 <= len(criteria) <= 32
                    or not all(short_id(k) for k in criteria)):
                raise ValueError("a bounded nonempty set of owner criteria is required")
            rows = {name: self.verify(grant, receipt, claim) for name, claim in criteria.items()}
            # Validate again after composing across files. This is a sequence of
            # bounded observations, not an atomic snapshot of the workspace.
            for name, claim in criteria.items():
                if rows[name].verdict is not Verdict.INSUFFICIENT:
                    rows[name] = self.verify(grant, receipt, claim)
            verdicts = {row.verdict for row in rows.values()}
            verdict = (Verdict.CONTRADICTED if Verdict.CONTRADICTED in verdicts else
                       Verdict.INSUFFICIENT if Verdict.INSUFFICIENT in verdicts else Verdict.SUPPORTED)
            root_current = self._root_available()
            status = self._status(grant) or (None if root_current else Reason.IDENTITY_MISMATCH)
            if status is not None:
                return Verdict.INSUFFICIENT, {k: Result(Verdict.INSUFFICIENT, reason=status) for k in rows}
            return verdict, rows

    def _root_available(self):
        try:
            return self.fd is not None and self._current_root()
        except (OSError, ValueError):
            return False


def _digest_ok(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _equal(observed, expected):
    if type(observed) is not type(expected):
        return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
    return Result(Verdict.SUPPORTED if observed == expected else Verdict.CONTRADICTED, observed)


def _process_claim(grant, events, kind, subject, expected):
    if subject is not None:
        return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
    started = [r for r in events if "pid" in r]
    done = [r for r in events if r["state"] == "exited"]
    incomplete = len(done) != len(grant.invocations)
    if kind == "started":
        return _equal(bool(started), expected)
    if kind == "terminated":
        return _equal(bool(started) and all("exit" in r for r in started), expected)
    if kind == "incomplete":
        return _equal(incomplete, expected)
    if kind == "cancelled":
        return _equal(any(r["state"] in ("cancelled", "not_started_cancelled") for r in events), expected)
    if kind == "exit_code" and len(grant.invocations) == 1 and done:
        return _equal(done[0]["exit"], expected)
    if kind == "tests_executed" and grant.tests and type(expected) is list and all(short_id(x) for x in expected):
        return _equal([r["test"] for r in done], expected)
    if grant.tests and not incomplete and kind in ("tests_passed", "tests_failed"):
        return _equal(sum((r["exit"] == 0) == (kind == "tests_passed") for r in done), expected)
    return Result(Verdict.INSUFFICIENT, reason=Reason.OBSERVATION_INCOMPLETE)


def _valid_artifact_expectation(kind, expected):
    if kind == "artifact_sha256":
        return _digest_ok(expected)
    if kind == "zip_members":
        return (type(expected) is list and all(valid_name(p) for p in expected)
                and len(set(expected)) == len(expected))
    if kind == "zip_manifest":
        return type(expected) is dict and all(valid_name(k) and _digest_ok(v) and k != "MANIFEST.json"
                                              for k, v in expected.items())
    return type(expected) is bool


def _zip_claim(raw, kind, expected):
    try:
        with ZipFile(BytesIO(raw)) as archive:
            info = archive.infolist()
            names = [i.filename for i in info]
            if (len(info) > 64 or any(not valid_name(n) for n in names)
                    or len(set(names)) != len(names) or len(set(n.casefold() for n in names)) != len(names)
                    or sum(i.file_size for i in info) > MAX_EXPANDED_ZIP
                    or any(i.flag_bits & 1 or i.compress_type not in (0, 8) or
                           (i.external_attr >> 28) not in (0, 8) for i in info)):
                return Result(Verdict.INSUFFICIENT, reason=Reason.INVALID_WITNESS)
            blobs = {n: archive.read(n) for n in names}
        if kind == "zip_members":
            return _equal(sorted(blobs), sorted(expected))
        manifest = blobs.pop("MANIFEST.json", None)
        entries = {k: digest(v) for k, v in blobs.items()}
        if manifest is None:
            return Result(Verdict.CONTRADICTED, entries)
        if json.loads(manifest, object_pairs_hook=_unique) != entries:
            return Result(Verdict.CONTRADICTED, entries, Reason.INVALID_WITNESS)
        return _equal(entries, expected)
    except (BadZipFile, ValueError, OSError, EOFError, RuntimeError, NotImplementedError):
        return Result(Verdict.INSUFFICIENT, reason=Reason.INVALID_WITNESS)


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate manifest key")
    return row
