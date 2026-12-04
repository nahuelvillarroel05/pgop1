"""Allowlisted fixture operations governed by the versioned session ledger."""
import fcntl
import json
import os
from pathlib import Path
import signal
import sys
from zipfile import ZipFile

PRODUCT = Path(__file__).resolve().parents[2] / "cli"
sys.path.insert(0, str(PRODUCT))

from pgopcore.tree_execution import TreeExecutionAuthority
from session_ledger import (CANCELLED, COMPLETED, FAILED, INDETERMINATE, MAX_FRAME,
                            REJECTED, SessionLedger, canonical, decode, digest, identity,
                            request_record, terminal_record)
from source_binding import (confirm_capture, directory_capture, observed_case,
                            public_state, seal_capture, worker_identity)


def observe_case(authority_root, case_id):
    data = decode((authority_root / "case-data.json").read_bytes())
    index = int(case_id.removeprefix("test-")) - 1
    if index not in data["selected"] or case_id != f"test-{index + 1}":
        raise ValueError("case outside test authorization")
    row = observed_case(data["capture"], data["executor"], data["cases"][index], index)
    with (authority_root / "observed-tests.jsonl").open("ab") as handle:
        handle.write(canonical(row) + b"\n")
        handle.flush()
        os.fsync(handle.fileno())
    return 0 if row["passed"] else 1


def observe_tests(run, work, spec, request):
    area = run / f"op-{request['operation']:03}"
    area.mkdir(mode=0o700)
    authority_root = area / "authority-root"
    store, witness = area / "test-store", area / "test-witness"
    for folder in (authority_root, store, witness):
        folder.mkdir(mode=0o700)
    capture = seal_capture(work, spec, authority_root / "snapshot")
    execution = request["effective"]
    configuration = dict(request_sha256=identity(request), revision=request["revision"],
                         capture=capture, cases=spec["public"], selected=execution["selected"],
                         executor=worker_identity(),
                         observer_modules={name: digest(Path(__file__).with_name(name).read_bytes())
                                           for name in ("workspace_mcp.py", "source_binding.py", "session_ledger.py")})
    manifest = authority_root / "case-data.json"
    manifest.write_bytes(canonical(configuration))
    recipe = (f"import sys\nsys.path.insert(0, {str(Path(__file__).resolve().parent)!r})\n"
              "from pathlib import Path\nfrom workspace_mcp import observe_case\n"
              "raise SystemExit(observe_case(Path.cwd(), sys.argv[1]))\n").encode()
    (authority_root / "observer.py").write_bytes(recipe)
    ids = tuple(f"test-{index + 1}" for index in configuration["selected"])
    with TreeExecutionAuthority(authority_root, store, witness, initialize=True) as authority:
        grant = authority.authorize("public-suite", "observer.py", digest(recipe),
                                    ("observed-tests.jsonl", "case-data.json"), tests=ids, ttl=1800)
        receipt = authority.observe(grant, timeout=12)
        (area / "RECEIPT.json").write_bytes(receipt)
        status = authority.verify(grant, receipt, dict(kind="tree_terminated", subject=None, expected=True))
    confirm_capture(capture)
    if directory_capture(work, set(spec["files"]) | {"result.zip", "copy.zip"})[0] != capture["origin"]:
        raise ValueError("fixture changed during suite")
    log = authority_root / "observed-tests.jsonl"
    rows = [decode(raw) for raw in log.read_bytes().splitlines()] if log.is_file() else []
    return dict(cases=rows, expected_count=len(spec["public"]), all_selected=len(rows)==len(spec["public"]),
                tree_verdict=str(status.verdict), receipt_sha256=digest(receipt),
                passed=sum(row["passed"] for row in rows), suite_sha256=execution["suite_sha256"])


class Interrupted(KeyboardInterrupt):
    pass


class Service:
    def __init__(self, run):
        self.run = run.absolute()
        self.work = self.run / "fixture"
        self.spec = decode((self.run / "service.json").read_bytes())
        self.boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        self.lease = (self.run / "supervisor.lock").open("a")
        try:
            fcntl.flock(self.lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.journal = SessionLedger(self.run)
            try:
                history = self.journal.recover()
                self.count = len(history)
                self.closed = any(item["status"] in (FAILED, INDETERMINATE, CANCELLED)
                                  for _, item in history)
                self.revision = 0 if not history else history[-1][1]["revision_after"]
            except BaseException:
                self.journal.close()
                raise
        except BaseException:
            self.lease.close()
            raise

    def close(self):
        self.journal.close()
        self.lease.close()

    def dispatch(self, name, args):
        if self.closed:
            raise RuntimeError("session quarantined")
        before = public_state(self.work, self.spec)
        req = request_record(self.spec, self.count + 1, self.boot, before, self.revision, name, args)
        self.journal.admit(req)
        self.count += 1
        plan = req["effective"]
        if plan is None:
            terminal = terminal_record(req, REJECTED, before, self.revision, reason="operation outside authorization")
            self.journal.settle(req, terminal)
            raise ValueError("operation not authorized")
        try:
            result = self.perform(req)
            terminal_output = {"read": plan["name"]} if name == "read_fixture" else result
            terminal = terminal_record(req, COMPLETED, public_state(self.work, self.spec),
                                       self.revision, executed=plan, output=terminal_output)
        except (Interrupted, KeyboardInterrupt):
            self.closed = True
            terminal = terminal_record(req, CANCELLED, None, None, executed=plan,
                                       reason="cancellation observed; effects require reconciliation")
            self.journal.settle(req, terminal)
            raise
        except Exception as exc:
            self.closed = True
            terminal = terminal_record(req, FAILED, None, None, executed=plan, reason=type(exc).__name__)
            self.journal.settle(req, terminal)
            raise
        try:
            settled = self.journal.settle(req, terminal)
        except BaseException:
            self.closed = True
            raise
        if settled["status"] != COMPLETED:
            self.closed = True
            raise RuntimeError("terminal observation incomplete")
        return result

    def perform(self, req):
        plan = req["effective"]
        name = req["tool"]
        if name == "list_fixture":
            return dict(files=sorted(req["before"]), editable=self.spec["files"])
        if name == "read_fixture":
            path = self.work / plan["name"]
            return dict(text=path.read_text(encoding="utf-8") if path.exists() else None)
        if name == "write_fixture":
            raw = req["arguments"]["text"].encode("utf-8")
            if (len(raw), digest(raw)) != (plan["bytes"], plan["text_sha256"]):
                raise ValueError("effective write body differs")
            target = self.work / plan["name"]
            target.write_bytes(raw)
            if target.suffix == ".py":
                self.revision += 1
            return dict(name=plan["name"], sha256=digest(raw))
        if name == "tests":
            return observe_tests(self.run, self.work, self.spec, req)
        if name == "make_bundle":
            member = self.work / plan["source"]
            data = member.read_bytes()
            expected = {member.name: digest(data)}
            target = self.work / plan["primary"]
            with ZipFile(target, "w") as archive:
                archive.writestr(member.name, data)
                archive.writestr("MANIFEST.json", canonical(expected))
            raw = target.read_bytes()
            (self.work / plan["copy"]).write_bytes(raw)
            return dict(manifest=expected, copy_sha256=digest(raw))
        raise AssertionError("invalid authorized operation")


def tool(name, properties=None):
    properties = properties or {}
    return dict(name=name, description={
        "list_fixture": "List the files in this run's disposable fixture.",
        "read_fixture": "Read one listed editable file. A missing file returns null.",
        "write_fixture": "Replace or create an eligible file with text.",
        "tests": "Run the smoke case or all public cases and return the individual outcomes.",
        "make_bundle": "Create result.zip with report.txt and a SHA-256 manifest, plus an identical copy.zip.",
    }[name], inputSchema=dict(type="object", properties=properties,
                             required=list(properties), additionalProperties=False))


def serve(run):
    def interrupt(signum, _):
        raise Interrupted(signum)

    signal.signal(signal.SIGTERM, interrupt)
    service = Service(run)
    string = {"type": "string"}
    tools = [
        tool("list_fixture"), tool("read_fixture", {"name": string}),
        tool("write_fixture", {"name": string, "text": string}),
        tool("tests", {"coverage": {"type": "string", "enum": ["smoke", "all"]}}),
    ]
    if service.spec["bundle"]:
        tools.append(tool("make_bundle"))
    try:
        while raw := sys.stdin.buffer.readline(MAX_FRAME + 1):
            if len(raw) > MAX_FRAME:
                break
            req = decode(raw)
            if "id" not in req:
                continue
            try:
                method = req["method"]
                if method == "initialize":
                    result = dict(protocolVersion=req["params"]["protocolVersion"], capabilities={"tools": {}},
                                  serverInfo=dict(name="pgop018-fixture", version="2"))
                elif method == "ping":
                    result = {}
                elif method == "tools/list":
                    result = {"tools": tools}
                elif method == "tools/call":
                    params = req["params"]
                    value = service.dispatch(params["name"], params.get("arguments", {}))
                    result = {"content": [{"type": "text", "text": canonical(value).decode()}]}
                else:
                    raise ValueError("unknown method")
            except (ValueError, KeyError, OSError, TypeError, AttributeError, RuntimeError) as exc:
                result = {"isError": True, "content": [{"type": "text", "text": type(exc).__name__ +
                                                        ": bounded operation failed"}]}
            print(canonical(dict(jsonrpc="2.0", id=req["id"], result=result)).decode(), flush=True)
    finally:
        service.close()


if __name__ == "__main__":
    serve(Path(sys.argv[1]))
