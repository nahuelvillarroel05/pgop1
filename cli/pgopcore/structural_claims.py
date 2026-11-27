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


def verify(claim, facts, raw, envelope, *, candidates=0):
    """Only the acquiring service supplies facts and source bytes."""
    def result(verdict, reason, spans=(), candidate_count=None):
        evidence = [{"role":role,"start":start,"end":end,"sha256":ast_v2.digest(raw[start:end])}
                    for role,(start,end) in spans]
        row = {**envelope, "claim":claim, "verdict":verdict, "reason":reason, "evidence":evidence}
        if candidate_count is not None:
            row["candidate_count"] = candidate_count
        return {**row, "evidence_sha256":ast_v2.digest(ast_v2.canonical(row))}
    if not predicate(claim):
        return result(UNKNOWN,"UNSUPPORTED_PREDICATE")
    if facts is None or envelope["coverage"]["status"] != "COMPLETE":
        return result(UNKNOWN,envelope["coverage"]["status"])
    mod = facts["module"]
    kind = claim["kind"]
    subject = claim["scope"] if kind == "import" else claim["qualified"]
    # Python normalizes lexical identifiers. The module is pinned by its file path;
    # the written fields of import clauses retain their exact token spelling.
    if subject.startswith(mod + "."):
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
        matches = [d for d in facts["declarations"] if d["qualified"] == subject
                   and ("node" not in claim or d["node"] == claim["node"])]
        if "start" in claim:
            matches = [d for d in matches if d["identifier_span"] == [claim["start"],claim["end"]]]
        if len(matches) > 1:
            if candidates and all(d["identifier_span"] is not None for d in matches[:candidates]):
                return result(UNKNOWN, "MULTIPLE_DECLARATIONS",
                              [("candidate_identifier", d["identifier_span"]) for d in matches[:candidates]],
                              candidate_count=len(matches))
            return result(UNKNOWN,"MULTIPLE_DECLARATIONS")
        if matches:
            hit = matches[0]
            return result("SUPPORTED","DECLARATION_MATCH",[("identifier",hit["identifier_span"]),
                                                            ("declaration",hit["declaration_span"])])
    return result("CONTRADICTED","COMPLETE_FILE_NO_MATCH",[("inspected_file",[0,len(raw)])])
