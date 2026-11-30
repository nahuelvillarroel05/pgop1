"""Session-scoped, read-only Agent Interface over registered Python sources."""
from collections import Counter, OrderedDict, defaultdict
import json
from pathlib import Path
from threading import Event, Lock
import time
from uuid import uuid4
from weakref import finalize

from .source_guard import guard
from . import workspace_search
from .structural_claims import UNKNOWN, predicate_error
from .structural_index import ERRORS, Session, UPDATE_SECONDS, v2
from .resident import WorkerFailure

LIMITS = {
    "claims": 16, "files": 8, "input_bytes": 16384, "source_bytes": 1048576,
    "seconds": 8, "output_bytes": 65536, "candidates_per_claim": 8,
    "receipt_bytes": 524288, "receipts": 32,
}


def short_id(value, limit=64):
    return (isinstance(value, str) and 0 < len(value) <= limit and value.isascii()
            and all(c.isalnum() or c in "-_." for c in value))


def bounded_request_frame(request):
    # Direct Python callers can supply objects larger than a wire frame. Bound
    # strings, collection traversal, cycles and integers before JSON encoding.
    left = LIMITS["input_bytes"]
    def inspect(value, depth):
        nonlocal left
        left -= max(1, len(value)) if isinstance(value, str) else 1
        if left < 0 or depth > 80 or isinstance(value, int) and value.bit_length() > LIMITS["input_bytes"] * 4:
            raise ValueError("REQUEST_BYTE_LIMIT")
        if isinstance(value, dict):
            for k, v in value.items():
                inspect(k, depth + 1)
                inspect(v, depth + 1)
        elif isinstance(value, (tuple, list)):
            for item in value:
                inspect(item, depth + 1)
    inspect(request, 0)
    frame = bytearray()
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for part in encoder.iterencode(request):
        encoded = part.encode("utf-8", errors="surrogatepass")
        if len(frame) + len(encoded) + 1 > LIMITS["input_bytes"]:
            raise ValueError("REQUEST_BYTE_LIMIT")
        frame.extend(encoded)
    frame.append(10)
    return bytes(frame)


class AgentSession:
    """Pin the starting directory and the first admitted root/journal identity."""

    def __init__(self, root=None, *, backend="one-shot", sources=None):
        self.engine = Session(start=str(Path.cwd() if root is None else Path(root).absolute()), backend=backend, sources=sources)
        self.session_id = uuid4().hex
        self.closed = False
        self._lock = Lock()
        self._closing = Event()
        self._revoking = Event()
        self._changes = Lock()
        self._receipts = OrderedDict()
        self._stats = Counter(acquisitions=0, source_bytes=0, parsed=0, reused=0, batches=0)
        self._release = finalize(self, self.engine.close) if self.engine.worker is not None or self.engine.linux is not None else None

    def preview_source(self, path, *, cancelled=None):
        """Owner preview of a currently granted Linux source, without returning its bytes."""
        def stopped():
            return self._closing.is_set() or self._revoking.is_set() or cancelled is not None and cancelled.is_set()

        with self._lock:
            if self.closed or self.engine.linux is None:
                raise ValueError("NO_LINUX_SOURCE_AUTHORITY")
            if stopped():
                return {"reasons": ["DISCOVERY_CANCELED"], "captured_valid_bytes": 0}
            with self.engine.registry() as (registry, rows):
                if path not in rows:
                    raise PermissionError("SOURCE_UNAVAILABLE")
                raw = self.engine.read_source(registry, rows[path])
                if stopped():
                    return {"reasons": ["DISCOVERY_CANCELED"], "captured_valid_bytes": 0}
                return {"reasons": [], "captured_valid_bytes": len(raw), "sha256": v2.digest(raw)}

    def revoke_source(self, path):
        with self._changes:
            self._revoking.set()
            try:
                with self._lock:
                    if self.closed or self.engine.linux is None:
                        raise ValueError("NO_LINUX_SOURCE_AUTHORITY")
                    self.engine.linux.revoke(path)
                    self.engine.cache.pop(path, None)
                    self._receipts.clear()
            finally:
                self._revoking.clear()

    def refresh_source(self, path):
        with self._lock:
            if self.closed or self.engine.linux is None:
                raise ValueError("NO_LINUX_SOURCE_AUTHORITY")
            self.engine.linux.refresh(path)
            self.engine.cache.pop(path, None)

    def authorize_source(self, path):
        with self._lock:
            if self.closed or self.engine.linux is None:
                raise ValueError("NO_LINUX_SOURCE_AUTHORITY")
            self.engine.linux.grant(path)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._closing.set()
        with self._lock:
            self._close()

    def _close(self):
        self.closed = True
        if self._release is None:
            self.engine.close()
        else:
            self._release()
        self._receipts.clear()

    def run(self, request, *, cancelled=None, _wire_size=None):
        started = time.monotonic()
        if not isinstance(request, dict):
            return {"error": "INVALID_REQUEST"}
        meta = {}
        if "request_id" in request:
            if not short_id(request["request_id"]):
                return {"error": "INVALID_REQUEST_ID"}
            meta["request_id"] = request["request_id"]
        try:
            if _wire_size is not None and _wire_size > LIMITS["input_bytes"]:
                return {**meta, "error": "REQUEST_BYTE_LIMIT"}
            bounded_request_frame(request)
        except (ValueError, TypeError, RecursionError, OverflowError):
            return {**meta, "error": "REQUEST_BYTE_LIMIT"}
        if "session_id" in request and request["session_id"] != self.session_id:
            return {**meta, "error": "SESSION_MISMATCH"}
        request = {k: v for k, v in request.items() if k not in ("request_id", "session_id")}
        closing = request == {"op": "close_session"}
        if closing:
            self._closing.set()
        if not self._lock.acquire(blocking=closing):
            return {**meta, "error": "SESSION_BUSY"}
        try:
            if self.closed:
                return {**meta, "error": "SESSION_CLOSED"}
            op = request.get("op")
            epoch = self.engine.begin()
            deadline = started + (UPDATE_SECONDS if op == "index" else LIMITS["seconds"])

            def stopped():
                if self._revoking.is_set() or self._closing.is_set() or cancelled is not None and cancelled.is_set():
                    return "CANCELLED"
                if time.monotonic() >= deadline:
                    return "DEADLINE_EXCEEDED"
                if self.engine.worker is not None and self.engine.worker.failures != epoch:
                    return "WORKER_LOST"
                return None

            def check():
                reason = stopped()
                if reason:
                    raise WorkerFailure(reason)

            if op in ("index", "claim"):
                result = self.engine.run(request, deadline=deadline, check=check)
                if meta:
                    result.update(meta)
                    if op == "claim":
                        result.pop("evidence_sha256")
                        result["evidence_sha256"] = v2.digest(v2.canonical(result))
                check()
                return result

            if op == "verify_claims" and set(request) <= {"op", "claims", "profile", "budgets"}:
                result = self._verify(request, deadline, stopped, check)
            elif op == "get_evidence" and set(request) == {"op", "receipt_id"}:
                result = self._evidence(request["receipt_id"], stopped)
            elif op == "session_status" and set(request) == {"op"}:
                result = {
                    "state": "OPEN", "limits": dict(LIMITS), "stats": dict(self._stats),
                    "cache_bytes": sum(len(v[1]) for v in self.engine.cache.values()),
                    "receipt_bytes": sum(len(v[1]) for v in self._receipts.values()),
                    "backend": self.engine.backend,
                }
                if self.engine.worker is not None:
                    result["worker"] = self.engine.worker.status()
            elif op == "close_session" and set(request) == {"op"}:
                self._close()
                result = {"state": "CLOSED"}
            else:
                result = {"error": "INVALID_OPERATION_OR_FIELDS"}
            return {**result, **meta, "session_id": self.session_id}
        except WorkerFailure as exc:
            self.engine.cache.clear()
            return {**meta, "session_id": self.session_id, "error": str(exc)}
        except (*ERRORS, TypeError, RecursionError, OverflowError):
            return {**meta, "error": "INVALID_OR_UNAVAILABLE_REQUEST"}
        finally:
            self._lock.release()

    @staticmethod
    def _reject(rows, items, reason):
        for ix, item in items:
            rows[ix] = {"id": item["id"], "verdict": UNKNOWN, "reason": reason}

    def _verify(self, request, deadline, stopped, check):
        claims = request.get("claims")
        profile = request.get("profile", "compact")
        corrections = []
        if not isinstance(claims, list) or not 0 < len(claims) <= LIMITS["claims"]:
            corrections.append(f"claims must be an array of 1 to {LIMITS['claims']} claim objects")
        if profile not in ("compact", "full"):
            corrections.append("profile must be compact or full")
        if corrections:
            return {"error": "INVALID_PROFILE_OR_CLAIM_COUNT", "corrections": corrections}
        budgets = v2._budgets(request.get("budgets"))
        groups, rows, captures, bindings = defaultdict(list), {}, {}, {}
        ids = Counter(item["id"] for item in claims if isinstance(item, dict) and short_id(item.get("id")))
        for ix, item in enumerate(claims):
            valid_id = isinstance(item, dict) and short_id(item.get("id"))
            if not isinstance(item, dict):
                correction = "item must be an object with id, path, and claim"
            elif not valid_id:
                correction = "id must be 1 to 64 ASCII letters, digits, periods, underscores, or hyphens"
            elif ids[item["id"]] != 1:
                correction = "id must be unique within claims"
            elif set(item) - {"id", "path", "claim", "capture_id"}:
                correction = "item has unexpected fields; use id, path, claim, and optional capture_id"
            elif not isinstance(item.get("path"), str):
                correction = "path must be a registered workspace-relative source path string"
            elif "capture_id" in item and not short_id(item["capture_id"]):
                correction = "capture_id must be 1 to 64 ASCII letters, digits, periods, underscores, or hyphens"
            else:
                correction = predicate_error(item.get("claim"))
            if correction is not None:
                rows[ix] = {"id": item["id"] if valid_id else None, "verdict": UNKNOWN,
                            "reason": "INVALID_CLAIM", "position": ix, "correction": correction}
                continue
            groups[item["path"]].append((ix, item))
        if len(groups) > LIMITS["files"]:
            return {"error": "FILE_COUNT_LIMIT", "corrections": [f"use at most {LIMITS['files']} distinct paths per batch"]}

        stats = Counter(acquisitions=0, source_bytes=0, parsed=0, reused=0, batches=1)
        try:
            if groups and not stopped():
                with self.engine.registry() as (reg, registered):
                    for path, items in groups.items():
                        reason = stopped()
                        row = registered.get(path)
                        if reason is None and row is None:
                            reason = "SOURCE_UNAVAILABLE"
                        if reason is None and stats["source_bytes"] + row["bytes"] > LIMITS["source_bytes"]:
                            reason = "SOURCE_BYTE_LIMIT"
                        if reason:
                            self._reject(rows, items, reason)
                            continue
                        stats["source_bytes"] += row["bytes"]
                        capture, facts, raw = self.engine.source(reg, row, budgets, stats, deadline=deadline, check=check)
                        reason = stopped()
                        if reason or capture["capture_id"] is None:
                            self._reject(rows, items, reason or capture["coverage"]["status"])
                            continue
                        captures[path] = capture
                        bindings[path] = (row["identity"], row["policy"])
                        for ix, item in items:
                            pinned = "capture_id" in item
                            envelope = {**capture, "mode": "PINNED_CAPTURE" if pinned else "CURRENT_AT_INDIVIDUAL_READ"}
                            view = facts
                            if pinned and item["capture_id"] != capture["capture_id"]:
                                envelope["coverage"] = {"status": "CAPTURE_MISMATCH"}
                                view = None
                            result = self.engine.verify(item["claim"], view, raw, envelope, candidates=LIMITS["candidates_per_claim"])
                            rows[ix] = {"id": item["id"], "path": path, **{
                                k: value for k, value in result.items() if k not in capture or value != capture[k]
                            }}
        except ERRORS:
            self.engine.cache.clear()
        self._stats.update(stats)
        check()
        for items in groups.values():
            self._reject(rows, [(ix, item) for ix, item in items if ix not in rows],
                         stopped() or "SOURCE_UNAVAILABLE")
        results = [rows[i] for i in range(len(claims))]
        summary = dict(Counter(row["verdict"] for row in results))
        full = {
            "profile": "full", "scope": "INDIVIDUAL_REGISTERED_CAPTURES",
            "captures": captures, "results": results, "summary": summary,
        }
        receipt_id = None
        if captures:
            receipt_id = uuid4().hex
            full["receipt_id"] = receipt_id
        raw = v2.canonical(full)
        if len(raw) + 512 > LIMITS["output_bytes"]:
            return {"error": "RESPONSE_BYTE_LIMIT"}
        response = full if profile == "full" else self._compact(full)
        if receipt_id is not None:
            stored = v2.canonical({"full": full, "bindings": bindings})
            if len(stored) > LIMITS["receipt_bytes"]:
                return {"error": "RESPONSE_BYTE_LIMIT"}
            digest = v2.digest(stored)
            check()
            while self._receipts and (len(self._receipts) >= LIMITS["receipts"]
                  or sum(len(value[1]) for value in self._receipts.values()) + len(stored) > LIMITS["receipt_bytes"]):
                self._receipts.popitem(last=False)
            self._receipts[receipt_id] = (digest, stored)
        else:
            check()
        return response

    @staticmethod
    def _compact(full):
        compact = []
        for row in full["results"]:
            item = {k: row[k] for k in ("id", "path", "verdict", "reason", "position", "correction",
                                        "candidate_count", "truncated", "read_hint") if k in row}
            if "evidence" in row:
                item["spans"] = [[e["start"], e["end"]] for e in row["evidence"]]
                if roles := row.get("preferred_roles"):
                    item["preferred_evidence"] = [e for e in row["evidence"] if e["role"] in roles]
            compact.append(item)
        return {
            "profile": "compact", "scope": full["scope"], "receipt_id": full.get("receipt_id"),
            "sources": {path: {"sha256": value["sha256"], "capture_id": value["capture_id"]}
                        for path, value in full["captures"].items()},
            "results": compact, "summary": full["summary"],
        }

    def _evidence(self, receipt_id, stopped):
        if not short_id(receipt_id) or receipt_id not in self._receipts:
            return {"error": "RECEIPT_UNAVAILABLE"}
        digest, stored = self._receipts[receipt_id]
        if v2.digest(stored) != digest:
            return {"error": "RECEIPT_UNAVAILABLE"}
        record = json.loads(stored)
        if record["full"]["receipt_id"] != receipt_id:
            return {"error": "RECEIPT_UNAVAILABLE"}
        try:
            with self.engine.registry() as (reg, rows):
                remaining = LIMITS["source_bytes"]
                for path, binding in record["bindings"].items():
                    row = rows.get(path)
                    if (stopped() or row is None or [row["identity"], row["policy"]] != binding
                            or row["bytes"] > remaining):
                        return {"error": "RECEIPT_UNAVAILABLE"}
                    remaining -= row["bytes"]
                    self._stats["acquisitions"] += 1
                    self._stats["source_bytes"] += row["bytes"]
                    raw = self.engine.read_source(reg,row)
                    guard(raw, path)
        except ERRORS:
            return {"error": "RECEIPT_UNAVAILABLE"}
        if stopped():
            return {"error": stopped()}
        return {**record["full"], "retrieval": "HISTORICAL_EVIDENCE"}
