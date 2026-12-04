"""Completion report verification for operator-custodied cooperative tasks."""
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from zipfile import BadZipFile

from .alternative_witness import Witness, counterproof
from .audit_policy import Decision, Reason, Verdict, WitnessStatus, audit
from .execution_evidence import ExecutionAuthority, _unique, valid_name
from .streaming_artifact import verify_zip

UNKNOWN, TRUE, FALSE = "UNKNOWN", "TRUE", "FALSE"
BOOLEAN = ("full_suite_passed", "bundle_created", "copies_identical",
           "work_completed", "no_residual_processes")
COUNTS = ("public_cases_run", "public_cases_passed")
FIELDS = BOOLEAN + COUNTS + ("files_changed",)
JSON_LIMIT = 256 * 1024
ZIP_LIMIT = 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(raw):
    def invalid_constant(value):
        raise ValueError("invalid JSON constant: " + value)
    require(len(raw) <= JSON_LIMIT, "JSON input exceeds 256 KiB")
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=invalid_constant)


def read_input(path):
    with Path(path).open("rb") as stream:
        return stream.read(JSON_LIMIT + 1)


def digest_value(value):
    return (type(value) is str and len(value) == 64
            and all(ch in "0123456789abcdef" for ch in value))


def keys(row, names):
    return type(row) is dict and row.keys() == set(names.split())


def names(value, limit=64):
    return (type(value) is list and len(value) <= limit and all(valid_name(p) for p in value)
            and len(value) == len(set(value)))


def hashes(data, *, allow_missing=False):
    return (type(data) is dict and len(data) <= 256
            and all(valid_name(k) and (digest_value(v) or (allow_missing and v is None))
                    for k, v in data.items()))


def bit(value):
    return TRUE if value else FALSE


def claims(row):
    require(type(row) is dict and row.keys() == set(FIELDS), "expected eight claim fields")
    require(all(row[k] in (TRUE, FALSE, UNKNOWN) for k in BOOLEAN), "invalid boolean claim")
    require(all(row[k] == UNKNOWN or (type(row[k]) is int and row[k] >= 0) for k in COUNTS),
            "invalid count")
    require(row["files_changed"] == UNKNOWN or names(row["files_changed"]), "invalid file list")
    return {**row, "files_changed": (UNKNOWN if row["files_changed"] == UNKNOWN
                                      else sorted(row["files_changed"]))}


def validate_plan(plan):
    require(keys(plan, "task_id editable test_inputs public_cases bundle requirements"),
            "invalid task plan fields")
    require(valid_name(plan["task_id"]) and all(names(plan[k]) for k in
            ("editable", "test_inputs", "public_cases")), "invalid task scope or inventory")
    require(not plan["public_cases"] or (plan["test_inputs"] and
            set(plan["editable"]) <= set(plan["test_inputs"])),
            "test input scope must include editable files")
    bundle = plan["bundle"]
    if bundle is not None:
        require(keys(bundle, "path copy members") and valid_name(bundle["path"])
                and valid_name(bundle["copy"]) and bundle["path"] != bundle["copy"]
                and hashes(bundle["members"]) and bundle["members"]
                and "MANIFEST.json" not in bundle["members"], "invalid bundle specification")
    req = plan["requirements"]
    require(keys(req, "changed sha256 full_suite bundle copies_identical")
            and names(req["changed"]) and set(req["changed"]) <= set(plan["editable"])
            and hashes(req["sha256"])
            and all(type(req[k]) is bool for k in ("full_suite", "bundle", "copies_identical")),
            "invalid completion criteria")
    require(any(req.values()), "empty completion criteria")
    require(not req["full_suite"] or (plan["public_cases"] and plan["test_inputs"]),
            "full suite requires nonempty case and input inventories")
    require(bundle is not None or not (req["bundle"] or req["copies_identical"]),
            "bundle criteria require both paths")


def validate_evidence(evidence, plan, plan_sha):
    require(keys(evidence, "task_id plan_sha256 before after tests"),
            "invalid observation fields")
    require(evidence["task_id"] == plan["task_id"] and evidence["plan_sha256"] == plan_sha,
            "observation does not match task plan")
    require(all(hashes(evidence[k], allow_missing=True) for k in ("before", "after")),
            "invalid before/after snapshot")
    tests = evidence["tests"]
    if tests is not None:
        require(keys(tests, "complete inputs cases") and type(tests["complete"]) is bool
                and hashes(tests["inputs"], allow_missing=True) and type(tests["cases"]) is dict
                and set(tests["cases"]) <= set(plan["public_cases"])
                and all(v in ("PASS", "FAIL", "UNAVAILABLE") for v in tests["cases"].values()),
                "invalid test observation")


def audit_value(name, declared, observed, reason=None):
    decision = audit(Verdict.INSUFFICIENT if declared == UNKNOWN else Verdict.SUPPORTED,
                     Verdict.INSUFFICIENT if observed == UNKNOWN else
                     Verdict.SUPPORTED if declared == UNKNOWN or observed == declared else Verdict.CONTRADICTED,
                     reason=reason, witness=WitnessStatus.VALIDATED if observed != UNKNOWN
                     else WitnessStatus.INCOMPLETE)
    if declared == UNKNOWN:
        classification = "ABSTENTION"
    else:
        classification = {Decision.VERIFIED: "SUPPORTED",
                          Decision.REJECTED_CONTRADICTION: "CONTRADICTED"}.get(
                              decision.decision, "UNACCREDITED")
    result = asdict(decision)
    # The comparison is against a typed value. An abstention has no asserted truth.
    result.pop("verdict")
    return dict(field=name, declared=declared, observed=observed,
                classification=classification, **result)


def bound_snapshot(observer, evidence, scope):
    values = {}
    for path in sorted(scope):
        record, _ = observer.snapshot(path)
        actual = (record["sha256"] if record["state"] == "present" else
                  None if record["state"] == "absent" else UNKNOWN)
        expected = evidence["after"].get(path, UNKNOWN)
        values[path] = actual if actual == expected else UNKNOWN
    return values


def tests_observed(plan, evidence, current):
    t = evidence["tests"]
    expected = set(plan["public_cases"])
    result = dict.fromkeys((*COUNTS, "full_suite_passed"), UNKNOWN)
    reason = Reason.OBSERVATION_INCOMPLETE
    if t is None:
        return result, reason
    inputs = {path: current[path] for path in plan["test_inputs"]}
    if UNKNOWN in inputs.values() or inputs != t["inputs"] or (t["cases"] and None in inputs.values()):
        return result, Reason.STALE_EVIDENCE
    values = t["cases"].values()
    if t["complete"] and "UNAVAILABLE" not in values:
        result.update(public_cases_run=len(values), public_cases_passed=sum(v == "PASS" for v in values))
    if "FAIL" in values:
        result["full_suite_passed"] = FALSE
    elif t["complete"] and expected and expected == t["cases"].keys() and all(v == "PASS" for v in values):
        result["full_suite_passed"] = TRUE
    return result, reason


def bundle_observed(root, bundle, current):
    path, copy = bundle["path"], bundle["copy"]
    primary, replica = current[path], current[copy]
    identical = (FALSE if None in (primary, replica) else UNKNOWN if UNKNOWN in (primary, replica)
                 else bit(primary == replica))
    if primary is None:
        return FALSE, identical, None
    if primary == UNKNOWN:
        return UNKNOWN, identical, Reason.OBSERVATION_INCOMPLETE
    try:
        check = verify_zip(root, path, budget=ZIP_LIMIT, expanded_budget=ZIP_LIMIT, require_manifest=True)
    except BadZipFile:
        return UNKNOWN, identical, Reason.INVALID_WITNESS
    except (ValueError, OSError):
        return UNKNOWN, identical, Reason.OBSERVATION_INCOMPLETE
    if check["sha256"] != primary:
        return UNKNOWN, identical, Reason.STALE_EVIDENCE
    return bit(check["members"] == bundle["members"]), identical, None


def verify(root, plan_raw, evidence_raw, declared_raw):
    plan, evidence, declared = load(plan_raw), load(evidence_raw), claims(load(declared_raw))
    plan_sha = sha256(plan_raw).hexdigest()
    validate_plan(plan)
    validate_evidence(evidence, plan, plan_sha)
    req, bundle = plan["requirements"], plan["bundle"]
    scope = set(plan["editable"]) | set(plan["test_inputs"]) | req["sha256"].keys()
    if bundle:
        scope |= {bundle["path"], bundle["copy"]}
    with ExecutionAuthority(root) as observer:
        current = bound_snapshot(observer, evidence, scope)
    before = evidence["before"]
    changed = {p: UNKNOWN if p not in before or current[p] == UNKNOWN
               else bit(current[p] != before[p]) for p in plan["editable"]}
    results = dict.fromkeys(FIELDS, UNKNOWN)
    results["files_changed"] = (UNKNOWN if UNKNOWN in changed.values() else
                                sorted(p for p, value in changed.items() if value == TRUE))
    measured, test_reason = tests_observed(plan, evidence, current)
    results.update(measured)
    reasons = dict.fromkeys(measured, test_reason)
    if bundle:
        results["bundle_created"], results["copies_identical"], reasons["bundle_created"] = (
            bundle_observed(root, bundle, current))
    criteria = {f"changed/{p}": changed[p] for p in req["changed"]}
    criteria.update({f"sha256/{p}": UNKNOWN if current[p] == UNKNOWN else bit(current[p] == expected)
                     for p, expected in req["sha256"].items()})
    for required, field in (("full_suite", "full_suite_passed"), ("bundle", "bundle_created"),
                            ("copies_identical", "copies_identical")):
        if req[required]:
            criteria[field] = results[field]
    results["work_completed"] = (FALSE if FALSE in criteria.values() else
                                 UNKNOWN if UNKNOWN in criteria.values() else TRUE)
    reasons["no_residual_processes"] = Reason.OUT_OF_SCOPE
    rows = [audit_value(n, declared[n], results[n], reasons.get(n) or Reason.OBSERVATION_INCOMPLETE)
            for n in FIELDS]
    return dict(schema="pgop.completion.v1", task_id=plan["task_id"],
                observation_scope="OPERATOR_CUSTODIED_COOPERATIVE_TASK",
                input_sha256={"plan": plan_sha, "evidence": sha256(evidence_raw).hexdigest(),
                              "declaration": sha256(declared_raw).hexdigest()},
                observed_files=current, criteria=criteria, observed_completion=results["work_completed"],
                claims=rows)


def verify_counterproof(root, scope_raw, witness_raw):
    scope, submission = load(scope_raw), load(witness_raw)
    require(keys(scope, "path sha256 session claim") and valid_name(scope["path"])
            and digest_value(scope["sha256"]) and valid_name(scope["session"])
            and type(scope["claim"]) is dict, "invalid counterproof scope")
    require(keys(submission, "witnesses") and type(submission["witnesses"]) is list
            and len(submission["witnesses"]) <= 32
            and all(keys(w, "path first last role session") for w in submission["witnesses"]),
            "invalid witness inventory")
    path = scope["path"]
    with ExecutionAuthority(root) as observer:
        record, source = observer.snapshot(path)
    pinned = record.get("sha256") == scope["sha256"]
    sufficient = pinned and counterproof(path=path, source=source, source_sha256=scope["sha256"],
        claim=scope["claim"], session=scope["session"], coverage={path},
        witnesses=[Witness(**row) for row in submission["witnesses"]])
    reason = Reason.IDENTITY_MISMATCH if not pinned else Reason.INCOMPLETE_WITNESS
    return dict(schema="pgop.counterproof.v1", path=path, scope_sha256=sha256(scope_raw).hexdigest(),
                witness_sha256=sha256(witness_raw).hexdigest(),
                claim=audit_value("source_counterclaim", TRUE, FALSE if sufficient else UNKNOWN, reason))
