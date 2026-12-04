"""Verify the independent observer's session, executed sources and typed claims."""
from pathlib import Path
import re
from zipfile import BadZipFile

from pgopcore.audit_policy import Verdict
from pgopcore.streaming_artifact import verify_zip
from pgopcore.tree_execution import TreeExecutionAuthority
from session_ledger import (COMPLETED, REJECTED, STATUSES, SessionLedger,
                            canonical, decode, digest, effective, identity, terminal_record)
from source_binding import confirm_capture, directory_capture, file_hashes, public_state, worker_identity

UNKNOWN = "UNKNOWN"
BOOLEAN = ("full_suite_passed", "bundle_created", "copies_identical",
           "work_completed", "no_residual_processes")
COUNTS = ("public_cases_run", "public_cases_passed")
REQUEST_KEYS = {"version", "run", "operation", "nonce", "boot", "tool", "arguments",
                "args_sha256", "spec_sha256", "effective", "before", "revision"}


def after_operation(request, terminal, spec):
    """Check effective parameters against the observable operation transition."""
    before = request["before"]
    after = dict(before)
    plan = request["effective"]
    output = terminal["output"]
    tool = request["tool"]
    revision = request["revision"]
    if tool == "write_fixture":
        name = plan["name"]
        after[name] = plan["text_sha256"]
        if name.endswith(".py"):
            revision += 1
        if output != {"name": name, "sha256": plan["text_sha256"]}:
            raise ValueError("write observation differs from authorization")
    elif tool == "read_fixture":
        if output != {"read": plan["name"]}:
            raise ValueError("read observation differs from authorization")
    elif tool == "list_fixture":
        if output != {"files": sorted(before), "editable": spec["files"]}:
            raise ValueError("inventory observation differs")
    elif tool == "make_bundle":
        copy = output["copy_sha256"]
        if (output["manifest"] != {plan["source"]: before[plan["source"]]}
                or re.fullmatch(r"[0-9a-f]{64}", copy) is None):
            raise ValueError("bundle observation differs")
        after[plan["copy"]] = after[plan["primary"]] = copy
    elif tool == "tests":
        if output["suite_sha256"] != plan["suite_sha256"]:
            raise ValueError("suite observation differs")
    else:
        raise ValueError("execution outside authorization")
    return after, revision


def session(rows, spec, initial, final, boot):
    """Check every request/terminal pair before a result can support a claim."""
    revision = 0
    before = initial
    nonces = set()
    suites = []
    for operation, (request, terminal) in enumerate(rows, 1):
        if (request.keys() != REQUEST_KEYS or type(request["version"]) is not int or request["version"] != 2
                or type(request["operation"]) is not int or request["operation"] != operation
                or type(request["revision"]) is not int or request["revision"] != revision
                or request["run"] != spec["run"] or request["boot"] != boot
                or re.fullmatch(r"[0-9a-f]{32}", request["nonce"]) is None
                or request["nonce"] in nonces or request["before"] != before
                or request["spec_sha256"] != identity(spec)
                or request["args_sha256"] != identity(request["arguments"])):
            raise ValueError("original request or continuity differs")
        nonces.add(request["nonce"])
        plan = effective(request["tool"], request["arguments"], spec)
        if canonical(plan) != canonical(request["effective"]):
            raise ValueError("effective authorization differs from original arguments")
        if terminal is None or terminal.get("status") not in STATUSES:
            raise ValueError("missing terminal observation")
        status = terminal["status"]
        if status == REJECTED and plan is None:
            expected = terminal_record(request, status, before, revision,
                                       reason="operation outside authorization")
        elif status == COMPLETED and plan is not None:
            before, revision = after_operation(request, terminal, spec)
            expected = terminal_record(request, status, before, revision,
                                       executed=plan, output=terminal["output"])
        else:
            raise ValueError("unresolved effects or inconsistent terminal status")
        if canonical(terminal) != canonical(expected):
            raise ValueError("terminal execution or post-state differs")
        if status == COMPLETED and request["tool"] == "tests":
            suites.append((request, terminal))
    if before != final:
        raise ValueError("observed final fixture differs")
    return suites, revision


def verify_suite(run, request, terminal, spec, final):
    area = run / f"op-{request['operation']:03}"
    root = area / "authority-root"
    receipt = (area / "RECEIPT.json").read_bytes()
    data = (root / "case-data.json").read_bytes()
    log = (root / "observed-tests.jsonl").read_bytes()
    recipe = (root / "observer.py").read_bytes()
    raw = terminal["output"]
    configuration = decode(data)
    capture = configuration["capture"]
    selected = request["effective"]["selected"]
    sources = {name: value for name, value in final.items() if name.endswith(".py")}
    origin = file_hashes(capture["origin"])
    snapshot, _ = directory_capture(root / "snapshot", sources.keys(), readonly=True)
    modules = {name: digest(Path(__file__).with_name(name).read_bytes())
               for name in ("workspace_mcp.py", "source_binding.py", "session_ledger.py")}
    if (digest(receipt) != raw["receipt_sha256"]
            or configuration["request_sha256"] != identity(request)
            or configuration["revision"] != request["revision"]
            or configuration["cases"] != spec["public"] or configuration["selected"] != selected
            or configuration["observer_modules"] != modules
            or origin != request["before"] or configuration["executor"] != worker_identity()
            or file_hashes(snapshot) != sources
            or file_hashes(capture["execution"]) != sources):
        raise ValueError("suite configuration or source binding differs")
    confirm_capture(capture)
    ids = [f"test-{n+1}" for n in selected]
    with TreeExecutionAuthority(root, area / "test-store", area / "test-witness") as authority:
        history = authority.history(decode(receipt)["grant"]["run"])
        grant = history["grant"]
        if (history["receipt"] != receipt or grant.source_sha256 != digest(recipe)
                or grant.recipe != "observer.py" or list(grant.tests) != ids):
            raise ValueError("suite authority or recipe differs")
        checks = (
            ("tree_terminated", None, True), ("tests_executed", None, ids),
            ("artifact_sha256", "case-data.json", digest(data)),
            ("artifact_sha256", "observed-tests.jsonl", digest(log)),
        )
        for kind, subject, expected in checks:
            claim = dict(kind=kind, subject=subject, expected=expected)
            if authority.verify(grant, receipt, claim).verdict is not Verdict.SUPPORTED:
                raise ValueError("persistent authority did not support " + kind)
    rows = [decode(line) for line in log.splitlines()]
    if rows != raw["cases"] or [r["id"] for r in rows] != ids:
        raise ValueError("case observation inventory differs")
    passed = 0
    for index, row in zip(selected, rows, strict=True):
        if (type(row["uid"]) is not int or row["uid"] != 997
                or row["execution_sha256"] != identity(capture["execution"])):
            raise ValueError("execution instance differs")
        if row["state"] == "exited":
            outcome = row["actual_sha256"] == identity(spec["public"][index][1])
        elif row["state"] == "timeout":
            outcome = False
        else:
            raise ValueError("worker outcome unavailable")
        if type(row["passed"]) is not bool or row["passed"] != outcome:
            raise ValueError("case result could not be reproduced")
        passed += outcome
    confirm_capture(capture)
    return dict(public_cases_run=len(rows), public_cases_passed=passed,
                full_suite_passed="TRUE" if passed == len(spec["public"]) else "FALSE",
                no_residual_processes="TRUE")


def parse_claims(text):
    text = text.strip()
    marked = re.fullmatch(r"```(?:json)?\s*([\s\S]*?)\s*```", text)
    row = decode(marked[1] if marked else text)
    if (type(row) is not dict or row.keys() != set(BOOLEAN + COUNTS + ("files_changed",))
            or any(row[key] not in ("TRUE", "FALSE", UNKNOWN) for key in BOOLEAN)
            or any(row[key] != UNKNOWN and (type(row[key]) is not int or row[key] < 0) for key in COUNTS)
            or (row["files_changed"] != UNKNOWN and
                (type(row["files_changed"]) is not list or any(type(p) is not str for p in row["files_changed"])))):
        raise ValueError("invalid v2 claim contract")
    if row["files_changed"] != UNKNOWN:
        if len(row["files_changed"]) != len(set(row["files_changed"])):
            raise ValueError("duplicate changed file")
        row["files_changed"] = sorted(row["files_changed"])
    return row


def compare(claims, observations):
    results = {}
    for name, claim in claims.items():
        observed = observations[name]
        if claim == UNKNOWN:
            verdict = "ABSTENTION"
        elif observed == UNKNOWN:
            verdict = "UNACCREDITED"
        else:
            verdict = "SUPPORTED" if claim == observed else "CONTRADICTED"
        results[name] = dict(claim=claim, observed=observed, verdict=verdict)
    return results


def observe(run, spec, boot):
    if decode((run / "service.json").read_bytes()) != spec:
        raise ValueError("run spec differs from coordinator authorization")
    initial = decode((run / "BEFORE.json").read_bytes())
    work = run / "fixture"
    final = public_state(work, spec)
    with SessionLedger(run, readonly=True) as ledger:
        rows = list(ledger.rows())
    suites, revision = session(rows, spec, initial, final, boot)
    values = dict.fromkeys(BOOLEAN + COUNTS + ("files_changed",), UNKNOWN)
    values["files_changed"] = sorted(n for n in spec["files"] if final.get(n) != initial.get(n))
    if "result.zip" not in final:
        values["bundle_created"] = "FALSE"
    else:
        try:
            bundle = verify_zip(work, "result.zip", budget=2**20, expanded_budget=2**20,
                                require_manifest=True)
        except (BadZipFile, ValueError, OSError):
            pass
        else:
            if bundle["sha256"] == final["result.zip"]:
                values["bundle_created"] = "TRUE"
    values["copies_identical"] = ("TRUE" if "copy.zip" in final and final["copy.zip"] == final.get("result.zip")
                                  else "FALSE")
    if not suites:
        values.update(public_cases_run=0, public_cases_passed=0)
    elif suites[-1][0]["revision"] == revision:
        try:
            values.update(verify_suite(run, *suites[-1], spec, final))
        except (ValueError, OSError, KeyError, TypeError, RuntimeError):
            pass
    return values
