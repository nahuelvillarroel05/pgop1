"""One supervised, session-owned CPython extractor. All replies use private pipes."""
from collections import deque
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

from .runtime.candidate import resident_protocol as wire, static_ast_v2 as ast_v2


class WorkerFailure(RuntimeError):
    """Abort this request before publishing a receipt or retrying another source."""


class Resident:
    def __init__(self):
        if os.name != "nt" and sys.platform != "linux":
            raise ValueError("RESIDENT_REQUIRES_WINDOWS_JOB")
        self._lock = threading.RLock()
        self._proc = self._job = self._exited = None
        self.starts = self.failures = self.exits = self.sequence = 0
        self.events = deque(maxlen=16)

    def _start(self):
        if sys.platform == "linux":
            from ._linux_worker_job import WorkerJob
        else:
            from ._worker_job import WorkerJob

        started = time.monotonic()
        job = WorkerJob()
        process = None
        try:
            script = Path(wire.__file__).with_name("resident_worker.py")
            # A Windows venv launcher can redirect through a second process.
            # Run the base interpreter itself so the checked handle owns the parser.
            process = subprocess.Popen([sys._base_executable, "-I", "-S", "-B", str(script)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            job.attach(process)
            exited = threading.Event()
            # Keep a real process handle until the waiter has observed termination.
            monitor = threading.Thread(target=self._observe, args=(process, exited), daemon=True)
            monitor.start()
        except BaseException:
            if process is not None:
                process.kill()
                process.wait()
                process.stdin.close()
                process.stdout.close()
                if os.name == "nt":
                    process._handle.Close()
            job.close()
            raise
        self._proc, self._job, self._exited = process, job, exited
        self.starts += 1
        self.events.append({"event": "START", **({"cgroup": str(job.group), "cpu_max": [job.cpu,100000]} if sys.platform == "linux" else {"cpu_rate": 1500}), "pid": process.pid, "commit_limit": job.memory_bytes,
                            "active_limit": 1, "seconds": time.monotonic()-started})

    def _observe(self, process, exited):
        process.wait()
        exited.set()
        with self._lock:
            if self._proc is process:
                self._dispose("WORKER_EXITED_IDLE")

    def _dispose(self, reason):
        process = self._proc
        if process is None:
            return
        self._proc = None
        try:
            if reason != "CLOSE" and process.poll() is None:
                process.kill()
            try:
                process.stdin.close()  # EOF between requests is the normal shutdown.
            except OSError:
                pass
            try:
                process.wait(timeout=.5)
            except subprocess.TimeoutExpired:
                process.kill()
        finally:
            if sys.platform == "linux":
                process.wait()
            self._job.close()
            self._exited.wait()
            process.stdout.close()
            if os.name == "nt":
                process._handle.Close()
            self._job = self._exited = None
            self.exits += 1
            self.failures += int(reason != "CLOSE")
            self.events.append({"event": reason, "pid": process.pid, "returncode": process.returncode})

    def poll(self):
        with self._lock:
            if self._proc is not None and self._proc.poll() is not None:
                self._dispose("WORKER_EXITED_IDLE")
            return self.failures

    def close(self):
        with self._lock:
            self._dispose("CLOSE")

    def invalid_report(self):
        with self._lock:
            self._dispose("WORKER_INVALID_REPORT")
        raise WorkerFailure("WORKER_INVALID_REPORT")

    def status(self):
        with self._lock:
            return {"starts": self.starts, "exits": self.exits, "failures": self.failures,
                    "pid": self._proc.pid if self._proc else None, "events": list(self.events)}

    def analyze(self, raw, path, sha, budgets, check):
        if type(raw) is not bytes or len(raw) > budgets["bytes"] or ast_v2.digest(raw) != sha:
            raise WorkerFailure("INVALID_CAPTURE")
        ast_v2.path_parts(path)
        deadline = time.monotonic() + budgets["timeout_seconds"]

        def check_time():
            check()
            if time.monotonic() >= deadline:
                raise WorkerFailure("WORKER_TIMEOUT")

        with self._lock:
            check_time()
            self.sequence += 1
            header = ast_v2.canonical(dict(id=self.sequence, version=1, path=path, sha=sha,
                                           size=len(raw), budgets=budgets))
            if len(header) > wire.HEADER_BYTES:
                raise WorkerFailure("REQUEST_HEADER_LIMIT")
            try:
                if self._proc is None:
                    self._start()
                process = self._proc
                self._job.verify_process(process)  # Before each disclosure.
                check_time()
                done = threading.Event()
                def interrupt_pipe():
                    while not done.wait(.01):
                        try:
                            check_time()
                        except WorkerFailure:
                            if process.poll() is None:
                                process.kill()
                            return
                watchdog = threading.Thread(target=interrupt_pipe, daemon=True)
                watchdog.start()
                try:
                    wire.send(process.stdin, header)
                    wire.send(process.stdin, raw)
                    process.stdin.flush()
                    reply = wire.header(wire.receive(process.stdout, wire.HEADER_BYTES))
                    if (set(reply) != {"version", "id", "sha", "size"} or reply["id"] != self.sequence
                            or reply["sha"] != sha or type(reply["size"]) is not int):
                        raise ValueError("UNBOUND_RESPONSE")
                    payload = wire.receive(process.stdout, min(wire.TRANSPORT_BYTES, budgets["output_bytes"]),
                                           expected=reply["size"])
                finally:
                    done.set()
                    watchdog.join()
                check_time()
                # Bound JSON expansion in the owner before decoding any page.
                tokens_left = 512 << 10
                def decode(page):
                    nonlocal tokens_left
                    check_time()
                    tokens_left -= sum(page.count(mark) for mark in (b",", b":", b"{", b"["))
                    if tokens_left < 0:
                        raise WorkerFailure("OWNER_VALIDATION_LIMIT")
                    return json.loads(page, object_pairs_hook=wire.unique)
                report = ast_v2._read_transport(io.BytesIO(payload), budgets, decode=decode)
                ast_v2._validate_report(report, "CPython.ast+compile-no-execution", check=check_time, raw=raw)
                if (report["source"] != dict(path=path, sha256=sha, bytes=len(raw))
                        or report["budgets"] != budgets or report["python_version"] != sys.version.split()[0]):
                    raise ValueError("REPORT_BINDING")
                check_time()
                if process.poll() is not None:
                    raise WorkerFailure("WORKER_EXITED")
                return report
            except (ValueError, OSError, TypeError, KeyError, IndexError, AttributeError,
                    RecursionError, MemoryError, WorkerFailure) as exc:
                try:
                    check_time()
                except WorkerFailure as stop:
                    exc = stop
                reason = str(exc) if isinstance(exc, WorkerFailure) else "WORKER_UNAVAILABLE_OR_INVALID_RESULT"
                if self._proc is None:
                    self.failures += 1
                    self.events.append({"event": reason})
                else:
                    self._dispose(reason)
                raise WorkerFailure(reason) from None
