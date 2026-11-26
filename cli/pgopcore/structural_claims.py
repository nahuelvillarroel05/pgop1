"""Experimental deterministic predicates over one admitted AST V2 capture."""
import unicodedata

from .runtime.candidate import static_ast_v2 as ast_v2

EXTRACTOR = "pgop.structural.ast-v2.3"
UNKNOWN = "INSUFFICIENT_EVIDENCE"


def qualified(value):
    return isinstance(value, str) and all(p.isidentifier() for p in value.split("."))


def predicate(claim):
    if not isinstance(claim, dict):
        return False
    kind = claim.get("kind")
    if kind == "import":
        return (set(claim) == {"kind","scope","module","level","name","alias"}
                and qualified(claim["scope"]) and (qualified(claim["name"]) or claim["name"] == "*")
                and (claim["alias"] is None or isinstance(claim["alias"],str) and claim["alias"].isidentifier())
                and type(claim["level"]) is int and claim["level"] >= 0
                and (claim["level"] == 0 and claim["module"] is None or qualified(claim["module"])
                     or claim["level"] > 0 and claim["module"] == ""))
    if kind not in ("symbol","location") or not qualified(claim.get("qualified")):
        return False
    fields = {"kind","qualified"}
    if "node" in claim:
        if claim["node"] not in ("ClassDef","FunctionDef","AsyncFunctionDef"):
            return False
        fields.add("node")
    if kind == "location" and ("start" in claim or "end" in claim):
        fields.update(("start","end"))
        if not (type(claim.get("start")) is int and type(claim.get("end")) is int
                and 0 <= claim["start"] < claim["end"]):
            return False
    return set(claim) == fields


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
