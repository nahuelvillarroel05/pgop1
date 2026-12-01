"""Receipt and freshness checks retained from the L7 participant."""
import json
import unicodedata
from hashlib import sha256
from bisect import bisect_right
from ..search import line_breaks

def source_lines(raw):
    lines = [line.decode('utf8') for line in raw.splitlines()]
    if lines:
        lines[0] = lines[0].removeprefix('\ufeff')
    return lines

from ..structural_claims import UNKNOWN

def witness_coordinates(raw, capture, cache):
    """Reuse token positions only inside this request, after the source digest check."""
    from ..runtime.candidate.static_ast_v2 import _source_coordinates
    if len(raw) > 65536:
        return _source_coordinates(raw)
    token = ("coordinates", capture["path"], capture["capture_id"], capture["sha256"])
    if token not in cache:
        cache[token] = _source_coordinates(raw)
    return cache[token]


def declaration_context(raw, identifier, declaration, qualified, path, cache, capture):
    """Join the receipt's exact byte anchors to a declaration and its actual AST parents."""
    from .lexical import analyze
    name = module(path)
    suffix = unicodedata.normalize("NFKC", qualified.removeprefix(name+"."))
    if "." not in suffix:
        # The accredited V2 symbol already establishes a module-level parent.
        return [1+bisect_right(line_breaks(raw), identifier["start"])]
    token = (path, hash_bytes(raw))
    if token not in cache:
        cache[token] = analyze(raw,name)
    index, _ = cache[token]
    if index is None:
        return None
    _, coordinates = witness_coordinates(raw, capture, cache)
    bounds = lambda e: [e["start"], e["end"]]
    for q, _, node, parents in index.names:
        if q == name+"."+suffix and coordinates(node) == {
                "identifier_span": bounds(identifier), "declaration_span": bounds(declaration)}:
            return [*parents, node.lineno]
    return None

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",",":"),ensure_ascii=False).encode("utf8")

def module(path):
    return path.removesuffix(".py").replace("/",".").removesuffix(".__init__")

def hash_bytes(data):
    return sha256(data).hexdigest()

def intact(evidence, raw):
    return bool(evidence) and all(
        type(e["start"]) is int and type(e["end"]) is int and
        0<=e["start"]<e["end"]<=len(raw) and hash_bytes(raw[e["start"]:e["end"]])==e["sha256"]
        for e in evidence)

def checked_result(ident, probe, verification, frozen, live, cache=None):
    cache = {} if cache is None else cache
    report=verification["report"]
    receipt=verification["receipt"] or {}
    path,claim=probe["path"],probe["claim"]
    rows=[r for r in report.get("results",[]) if r["id"]==ident]
    rows_full=[r for r in receipt.get("results",[]) if r["id"]==ident]
    if len(rows)!=1:
        return None,"MISSING_OR_DUPLICATE_ENGINE_ROW"
    row,=rows
    if len(rows_full)!=1:
        return None,row["reason"]
    full,=rows_full
    capture=receipt.get("captures",{}).get(path,{})
    compact=report.get("sources",{}).get(path,{})
    coverage=capture.get("coverage",{})
    raw=frozen[path]
    breaks=line_breaks(raw)
    if raw!=live.get(path):
        return None,"STALE_WORKSPACE_BYTES"
    if (not report.get("receipt_id") or receipt.get("receipt_id")!=report["receipt_id"] or
        not report.get("session_id") or receipt.get("session_id")!=report["session_id"] or
        report.get("profile")!="compact" or receipt.get("profile")!="full" or
        report.get("scope")!="INDIVIDUAL_REGISTERED_CAPTURES" or receipt.get("retrieval")!="HISTORICAL_EVIDENCE" or
        receipt.get("scope")!="INDIVIDUAL_REGISTERED_CAPTURES" or full.get("mode")!="CURRENT_AT_INDIVIDUAL_READ" or
        full.get("claim")!=claim or capture.get("path")!=path or capture.get("module")!=module(path) or
        capture.get("scope")!="ONE_REGISTERED_FILE" or capture.get("extractor")!="pgop.structural.ast-v2.3" or
        any(row.get(k)!=full.get(k) for k in ("path","verdict","reason","candidate_count","truncated")) or
        row.get("path")!=path or coverage.get("status")!="COMPLETE" or coverage.get("pending_units")!=0 or
        coverage.get("inspected_span")!=[0,len(raw)] or not compact.get("capture_id") or
        compact.get("capture_id")!=capture.get("capture_id") or hash_bytes(raw)!=capture.get("sha256") or
        compact.get("sha256")!=capture.get("sha256") or row.get("truncated")):
        return None, row["reason"] if coverage.get("status")=="PARTIAL" else "AUTHORITY_GATE"
    envelope={**capture, **{k:v for k,v in full.items() if k not in {"id","evidence_sha256"}}}
    evidence=full.get("evidence",[])
    encoded=json.dumps(envelope,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")
    if hash_bytes(encoded)!=full.get("evidence_sha256") or not intact(evidence,raw):
        return None,"EVIDENCE_INTEGRITY"
    preferred=[e for e in evidence if e["role"] in full.get("preferred_roles",[])]
    compact_preferred=[{k:v for k,v in e.items() if k!="lines"} for e in row.get("preferred_evidence",[])]
    if row.get("spans")!=[[e["start"],e["end"]] for e in evidence] or compact_preferred!=preferred:
        return None,"COMPACT_FULL_EVIDENCE_MISMATCH"
    verdict,why=row["verdict"],row["reason"]
    if (verdict,why)==("CONTRADICTED","COMPLETE_FILE_NO_MATCH"):
        if len(preferred)!=1 or preferred[0]["role"]!="inspected_file" or [preferred[0]["start"],preferred[0]["end"]]!=[0,len(raw)]:
            return None,"ABSENCE_NOT_EXHAUSTIVE"
        spans=[]
        absence=[path]
    elif (verdict,why) in {("SUPPORTED","DECLARATION_MATCH"),("SUPPORTED","SYNTACTIC_IMPORT"),
                         (UNKNOWN,"MULTIPLE_DECLARATIONS")}:
        expected_roles={"DECLARATION_MATCH":"declaration","SYNTACTIC_IMPORT":"statement",
                        "MULTIPLE_DECLARATIONS":"candidate_declaration"}
        n=full.get("candidate_count",0) if verdict==UNKNOWN else 1
        if not n or len(preferred)!=n or any(e["role"]!=expected_roles[why] for e in preferred):
            return None,"MISSING_CANDIDATES_OR_WITNESS"
        spans=[]
        absence=[]
        if why!="SYNTACTIC_IMPORT":
            role="identifier" if why=="DECLARATION_MATCH" else "candidate_identifier"
            anchors=[e for e in evidence if e["role"]==role]
            if len(anchors)!=len(preferred):
                return None,"MISSING_IDENTIFIER_ANCHOR"
        else:
            anchors=preferred
        for e,anchor in zip(preferred,anchors):
            first=1+bisect_right(breaks,e["start"])
            if why=="SYNTACTIC_IMPORT":
                last=1+bisect_right(breaks,e["end"]-1)
                spans.append([path,first,last])
            else:
                if not e["start"]<=anchor["start"]<anchor["end"]<=e["end"]:
                    return None,"IDENTIFIER_OUTSIDE_DECLARATION"
                context=declaration_context(raw,anchor,e,claim["qualified"],path,cache,capture)
                if not context:
                    return None,"LEXICAL_CONTEXT_UNAVAILABLE"
                spans.extend([path,line,line] for line in context if [path,line,line] not in spans)
    else:
        return None,why
    if any(b-a>=4 for _,a,b in spans) or sum(b-a+1 for _,a,b in spans)>10:
        return None,"CONTEXT_OVER_EVIDENCE_BUDGET"
    hashes=[{"path":p,"first":a,"last":b,"sha256":hash_bytes(b"".join(frozen[p].splitlines(keepends=True)[a-1:b]))}
            for p,a,b in spans]
    return {"verdict":verdict,"evidence":spans,"absence":absence,"evidence_lines_sha256":hashes,
            "engine_evidence":evidence,"predicate":probe,"receipt_id":receipt["receipt_id"],
            "capture":capture,"coverage":coverage,"reason":why}, "ADMITTED"
def validate_current(wire, row):
    capture = row["capture"]
    claim = {"id":"freshness", **row["predicate"], "capture_id":capture["capture_id"]}
    report = wire.tool("verify_claims", {"claims":[claim], "profile":"full"})
    results = report.get("results", [])
    result = results[0] if len(results)==1 else {}
    return _pin_result(wire, row, claim, report, result, {})


def _pin_result(wire, row, claim, report, result, receipts):
    capture = row["capture"]
    source = report.get("captures", {}).get(capture["path"], {})
    session = report.get("session_id")
    pinned = (bool(session) and report.get("profile")=="full" and
              report.get("scope")=="INDIVIDUAL_REGISTERED_CAPTURES" and
              source.get("capture_id")==capture["capture_id"] and
              source.get("sha256")==capture["sha256"] and
              source.get("coverage")==row["coverage"] and
              result.get("mode")=="PINNED_CAPTURE" and result.get("id")==claim["id"] and
              result.get("path")==capture["path"] and result.get("claim")==claim["claim"] and
              result.get("verdict")==row["verdict"] and result.get("reason")==row["reason"] and
              result.get("evidence")==row["engine_evidence"])
    # The original receipt also checks the registered policy that applied at admission.
    rid = row["receipt_id"]
    if pinned and rid not in receipts:
        receipts[rid] = wire.tool("get_evidence", {"receipt_id":rid})
    receipt = receipts.get(rid, {}) if pinned else {}
    current = (pinned and receipt.get("receipt_id")==row["receipt_id"] and
               receipt.get("session_id")==session and receipt.get("retrieval")=="HISTORICAL_EVIDENCE" and
               receipt.get("captures", {}).get(capture["path"])==capture)
    return {"current":current, "capture_id":capture["capture_id"], "receipt_id":row["receipt_id"],
            "native_capture_id":source.get("capture_id"),"native_reason":result.get("reason", report.get("error")),
            "native_receipt_error":receipt.get("error")}


def validate_group(wire, rows):
    """One shared original receipt and source per group. Rows are native anchors."""
    if len(rows) == 1:
        return [validate_current(wire, rows[0])]
    claims = [{"id":f"fresh{i}", **row["predicate"], "capture_id":row["capture"]["capture_id"]}
              for i, row in enumerate(rows)]
    report = wire.tool("verify_claims", {"claims":claims, "profile":"full"})
    if report.get("error") in ("RESPONSE_BYTE_LIMIT", "REQUEST_BYTE_LIMIT"):
        return [validate_current(wire, row) for row in rows]
    results = report.get("results", [])
    if len(results) != len(rows):
        results = [{} for _ in rows]
    receipts = {}
    return [_pin_result(wire, row, claim, report, result, receipts)
            for row, claim, result in zip(rows, claims, results, strict=True)]
