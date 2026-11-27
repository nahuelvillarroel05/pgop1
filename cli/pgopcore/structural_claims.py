"""Experimental deterministic predicates over one admitted AST V2 capture."""
import unicodedata

from .runtime.candidate import static_ast_v2 as ast_v2

EXTRACTOR = "pgop.structural.ast-v2.3"
UNKNOWN = "INSUFFICIENT_EVIDENCE"


def qualified(value):
    return isinstance(value, str) and all(p.isidentifier() for p in value.split("."))


def predicate_error(claim):
    """Return a corrective message for the existing predicate grammar."""
    if not isinstance(claim, dict):
        return "claim must be an object with a kind field"
    kind = claim.get("kind")
    if kind == "import":
        if set(claim) != {"kind", "scope", "module", "level", "name", "alias"}:
            return "claim import requires exactly kind, scope, module, level, name, alias"
        if not qualified(claim["scope"]):
            return "claim.scope must be a dotted Python name including the file module"
        if not (qualified(claim["name"]) or claim["name"] == "*"):
            return "claim.name must be a dotted Python name or '*'"
        if not (claim["alias"] is None or isinstance(claim["alias"], str) and claim["alias"].isidentifier()):
            return "claim.alias must be a Python identifier or null"
        level, module = claim["level"], claim["module"]
        if type(level) is not int or level < 0:
            return "claim.level must be a nonnegative integer"
        if not (level == 0 and module is None or qualified(module) or level > 0 and module == ""):
            return "claim.module must be a dotted Python name, null at level 0, or empty with a positive level"
        return None
    if kind not in ("symbol", "location"):
        return "claim.kind must be symbol, location, or import"
    if not qualified(claim.get("qualified")):
        return "claim.qualified must be a dotted Python name including the file module"
    fields = {"kind","qualified"}
    if "node" in claim:
        if claim["node"] not in ("ClassDef","FunctionDef","AsyncFunctionDef"):
            return "claim.node must be ClassDef, FunctionDef, or AsyncFunctionDef"
        fields.add("node")
    if kind == "location" and ("start" in claim or "end" in claim):
        fields.update(("start","end"))
        if not (type(claim.get("start")) is int and type(claim.get("end")) is int
                and 0 <= claim["start"] < claim["end"]):
            return "claim.start and claim.end must both be integer byte offsets with 0 <= start < end"
    if set(claim) != fields:
        allowed = "kind, qualified, optional node"
        if kind == "location":
            allowed += ", optional start and end together"
        return "claim has unexpected fields; use " + allowed
    return None


def predicate(claim):
    return predicate_error(claim) is None


def matching_declarations(claim, facts):
    subject = claim["qualified"]
    module = facts["module"]
    if subject.startswith(module + "."):
        subject = module + "." + unicodedata.normalize("NFKC", subject[len(module)+1:])
    return [d for d in facts["declarations"] if d["qualified"] == subject
            and ("node" not in claim or d["node"] == claim["node"])
            and ("start" not in claim or d["identifier_span"] == [claim["start"], claim["end"]])]


def verify(claim, facts, raw, envelope, *, candidates=0):
    """Only the acquiring service supplies facts and source bytes."""
    def result(verdict, reason, spans=(), **details):
        evidence = [{"role":role,"start":start,"end":end,"sha256":ast_v2.digest(raw[start:end])}
                    for role,(start,end) in spans]
        row = {**envelope, "claim":claim, "verdict":verdict, "reason":reason, "evidence":evidence}
        row.update(details)
        if candidates and evidence:
            roles = {
                "DECLARATION_MATCH": ["declaration", "identifier"] if "start" in claim else ["declaration"],
                "MODULE_CAPTURE": ["module"], "SYNTACTIC_IMPORT": ["statement"],
                "MULTIPLE_DECLARATIONS": ["candidate_declaration"],
                "COMPLETE_FILE_NO_MATCH": ["inspected_file"],
            }
            row["preferred_roles"] = roles[reason]
        return {**row, "evidence_sha256":ast_v2.digest(ast_v2.canonical(row))}
    if not predicate(claim):
        return result(UNKNOWN,"UNSUPPORTED_PREDICATE")
    if candidates and facts and envelope["coverage"]["status"] == "PARTIAL":
        # V2 retains declarations of complete units even when a sibling or parent
        # exceeds its unit budget. These locations guide a read, never a verdict.
        hits = [] if claim["kind"] == "import" else matching_declarations(claim, facts)
        hints = []
        for hit in hits[:candidates]:
            start, end = hit["declaration_span"]
            hints.append({"start": start, "end": end, "sha256": ast_v2.digest(raw[start:end])})
        return result(UNKNOWN, "PARTIAL", read_hint={
            "action": "INSPECT_SOURCE", "reason": "UNIT_NODE_LIMIT",
            "pending_units": envelope["coverage"]["pending_units"],
            "locations": hints, "known_matches": len(hits), "truncated": len(hits) > candidates,
            "exhaustive": False, "retry_same_capture_and_budgets": False,
        })
    if facts is None or envelope["coverage"]["status"] != "COMPLETE":
        return result(UNKNOWN,envelope["coverage"]["status"])
    mod = facts["module"]
    kind = claim["kind"]
    subject = claim["scope"] if kind == "import" else claim["qualified"]
    # Python normalizes lexical identifiers. The module is pinned by its file path;
    # the written fields of import clauses retain their exact token spelling.
    if kind == "import" and subject.startswith(mod + "."):
        subject = mod + "." + unicodedata.normalize("NFKC", subject[len(mod)+1:])
    if subject != mod and not subject.startswith(mod + "."):
        return result(UNKNOWN,"OUTSIDE_FILE_MODULE")
    if kind == "symbol" and subject == mod and "node" not in claim:
        return result("SUPPORTED","MODULE_CAPTURE",[("module",[0,len(raw)])])
    if kind == "import":
        matches = [r for r in facts["relations"] if r["kind"] == "imports" and r["scope"] == subject
                   and r["level"] == claim["level"] and r["module"] == claim["module"]
                   and {"name":claim["name"],"asname":claim["alias"]} in r["aliases"]]
        if matches:
            hit = matches[0]
            index = hit["aliases"].index({"name":claim["name"],"asname":claim["alias"]})
            return result("SUPPORTED","SYNTACTIC_IMPORT", [("statement",hit["statement_span"]),
                                                            ("alias",hit["alias_spans"][index])])
    else:
        matches = matching_declarations(claim, facts)
        if len(matches) > 1:
            if candidates and all(d["identifier_span"] is not None for d in matches[:candidates]):
                visible = matches[:candidates]
                spans = [("candidate_identifier", d["identifier_span"]) for d in visible]
                spans.extend(("candidate_declaration", d["declaration_span"]) for d in visible)
                return result(UNKNOWN, "MULTIPLE_DECLARATIONS", spans,
                              candidate_count=len(matches), truncated=len(matches) > candidates)
            return result(UNKNOWN,"MULTIPLE_DECLARATIONS")
        if matches:
            hit = matches[0]
            return result("SUPPORTED","DECLARATION_MATCH",[("identifier",hit["identifier_span"]),
                                                            ("declaration",hit["declaration_span"])])
    return result("CONTRADICTED","COMPLETE_FILE_NO_MATCH",[("inspected_file",[0,len(raw)])])
