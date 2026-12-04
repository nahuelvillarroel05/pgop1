"""Observe bounded, owner-approved recipes inside a delegated cgroup v2."""
from hashlib import sha256
import os
from pathlib import Path
import selectors
import subprocess
from tempfile import TemporaryFile
import time
from uuid import uuid4

from .execution_evidence import ENV, Result, _equal
from .audit_policy import Reason, Verdict
from .persistent_execution import PersistentExecutionAuthority

# The trusted interpreter waits for the supervisor to attach it before running
# any recipe code. It exits without evaluating stdin if the admission pipe closes.
ENTRY = """import os, sys
gate = int(sys.argv.pop(1))
admitted = os.read(gate, 1)
os.close(gate)
if admitted != b'+':
    sys.exit(125)
sys.argv[0] = '-'
exec(compile(sys.stdin.buffer.read(), '<authorized-recipe>', 'exec'),
     {'__name__': '__main__', '__file__': '<authorized-recipe>'})
"""
LOG_BYTES = 384
POLL_SECONDS = 0.02
CLEANUP_SECONDS = 2


class StreamObservation:
    def __init__(self, allowed_lines):
        self.allowed_lines = allowed_lines
        self.seen = 0
        self.prefix = bytearray()

    def drain(self, fd):
        try:
            chunk = os.read(fd, 16384)
        except BlockingIOError:
            return False
        self.seen += len(chunk)
        if self.allowed_lines:
            self.prefix.extend(chunk[:LOG_BYTES - len(self.prefix)])
        return not chunk

    def document(self, eof):
        # Export only complete, owner-selected lines. A prefix matching an
        # allowed line within a longer secret-bearing line is never exported.
        lines = bytes(self.prefix).split(b"\n")[:-1]
        kept = [line.decode("ascii") for line in lines if line in self.allowed_lines]
        return dict(bytes_read=self.seen, eof=eof, truncated=self.seen > LOG_BYTES,
                    withheld=self.seen > sum(len(line) + 1 for line in kept),
                    exported_lines=kept)


class TreeExecutionAuthority(PersistentExecutionAuthority):
    """Requires the owner to prevent the workload from modifying its own cgroup."""

    def __init__(self, *args, allowed_lines=(), **kwargs):
        if (type(allowed_lines) is not tuple or len(allowed_lines) > 12
                or any(type(line) is not bytes or not 1 <= len(line) <= 48
                       or any(b < 32 or b > 126 for b in line) for line in allowed_lines)):
            raise ValueError("invalid export allowlist")
        self.allowed_lines = frozenset(allowed_lines)
        proc = Path("/proc/self/cgroup").read_text().strip()
        if not proc.startswith("0::/") or "\n" in proc:
            raise ValueError("cgroup v2 required")
        self.cgroup = Path("/sys/fs/cgroup") / proc[4:]
        if self.cgroup.name == "controller" and self.cgroup.parent.name.endswith(".service"):
            self.cgroup = self.cgroup.parent
        if not self.cgroup.name.endswith(".service"):
            raise ValueError("delegated service required")
        super().__init__(*args, **kwargs)

    @staticmethod
    def populated(group):
        events = dict(line.split() for line in (group / "cgroup.events").read_text().splitlines())
        if events.get("populated") not in ("0", "1"):
            raise ValueError("invalid cgroup status")
        return events["populated"] == "1"

    def _launch(self, grant, root_fd, raw, args, cancel, timeout):
        group = self.cgroup / ("pgop-exec-" + uuid4().hex)
        group.mkdir()
        try:
            return self._run_group(group, grant, root_fd, raw, args, cancel, timeout)
        finally:
            if self.populated(group):
                (group / "cgroup.kill").write_text("1")
            deadline = time.monotonic() + CLEANUP_SECONDS
            while self.populated(group) and time.monotonic() < deadline:
                time.sleep(POLL_SECONDS)
            if self.populated(group):
                raise RuntimeError("cgroup cleanup could not be proven")
            group.rmdir()

    def _run_group(self, group, grant, root_fd, raw, args, cancel, timeout):
        started = time.monotonic_ns()
        read, write = os.pipe2(os.O_CLOEXEC)
        child = None
        pidfd = None
        try:
            with TemporaryFile() as source, selectors.DefaultSelector() as selector:
                source.write(raw)
                source.seek(0)
                with self.lock:
                    if self._status(grant) is not None or not self._current_root():
                        raise PermissionError("execution authorization or root changed")
                    if cancel is not None and cancel.is_set():
                        return dict(state="not_started_cancelled", group_admitted=False)
                    st = os.stat(self.python)
                    if (st.st_dev, st.st_ino, st.st_ctime_ns, st.st_size) != self.python_identity:
                        raise PermissionError("interpreter identity changed")
                    child = subprocess.Popen([self.python, "-I", "-B", "-c", ENTRY, str(read), *args],
                                             pass_fds=(read,), stdin=source, stdout=subprocess.PIPE,
                                             stderr=subprocess.PIPE, env=ENV, start_new_session=True,
                                             cwd=f"/proc/self/fd/{root_fd}")
                    pidfd = os.pidfd_open(child.pid)
                    (group / "cgroup.procs").write_text(str(child.pid))
                    if (str(child.pid) not in (group / "cgroup.procs").read_text().split()
                            or not self.populated(group)):
                        raise RuntimeError("could not bind process to cgroup")
                    os.write(write, b"+")
                streams = {}
                for name, pipe in (("stdout", child.stdout), ("stderr", child.stderr)):
                    os.set_blocking(pipe.fileno(), False)
                    selector.register(pipe, selectors.EVENT_READ, name)
                    streams[name] = StreamObservation(self.allowed_lines)
                eof = set()
                observed_pids = {child.pid}
                deadline = started + int(timeout * 10**9)
                stopped = None
                after_main = False
                killed = False
                while True:
                    members = (group / "cgroup.procs").read_text().split()
                    # This census is sampled. A short-lived descendant may not
                    # appear here, while the kernel still accounts for emptiness.
                    observed_pids.update(int(pid) for pid in members if len(observed_pids) < 64)
                    main_exit = child.poll()
                    populated = self.populated(group)
                    after_main |= main_exit is not None and populated
                    if main_exit is not None and not populated and len(eof) == 2:
                        break
                    now = time.monotonic_ns()
                    if stopped is None:
                        with self.lock:
                            invalidated = self._status(grant) is not None
                        if invalidated or (cancel is not None and cancel.is_set()) or now >= deadline:
                            stopped = ("revoked_or_expired" if invalidated else
                                       "cancelled" if cancel is not None and cancel.is_set() else "timeout")
                            (group / "cgroup.kill").write_text("1")
                            killed = True
                            deadline = now + int(CLEANUP_SECONDS * 10**9)
                    elif now >= deadline:
                        raise RuntimeError("incomplete cancellation or unclosed log streams")
                    for key, _ in selector.select(POLL_SECONDS):
                        if streams[key.data].drain(key.fd):
                            eof.add(key.data)
                            selector.unregister(key.fileobj)
                state = stopped or ("exited" if main_exit >= 0 else "interrupted")
                return dict(state=state, pid=child.pid, exit=main_exit,
                            started_ns=started, ended_ns=time.monotonic_ns(),
                            executable=[self.python, *self.python_identity],
                            entry_sha256=sha256(ENTRY.encode()).hexdigest(),
                            group=group.name, group_admitted=True, group_empty=True,
                            after_main=after_main, sampled_pids=sorted(observed_pids), group_killed=killed,
                            logs={name: log.document(name in eof) for name, log in streams.items()})
        finally:
            os.close(read)
            os.close(write)
            if child is not None:
                try:
                    if child.poll() is None:
                        child.kill()
                    child.wait(timeout=CLEANUP_SECONDS)
                finally:
                    child.stdout.close()
                    child.stderr.close()
            if pidfd is not None:
                os.close(pidfd)

    def _claim(self, grant, body, claim):
        if claim["kind"] == "tree_terminated":
            if claim["subject"] is not None:
                return Result(Verdict.INSUFFICIENT, reason=Reason.OUT_OF_SCOPE)
            rows = body["processes"]
            if (len(rows) != len(grant.invocations) or
                    not all(row.get("group_admitted") and row.get("group_empty") for row in rows)):
                return Result(Verdict.INSUFFICIENT, reason=Reason.OBSERVATION_INCOMPLETE)
            return _equal(True, claim["expected"])
        return super()._claim(grant, body, claim)
