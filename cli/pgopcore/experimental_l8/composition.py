"""Bounded claim plans. Only the verifier supplies structural verdicts and live receipts."""
import json
import re
from pgopcore.structural_claims import predicate_error
from pgopcore.structural_index import module_name

S, C, U = "SUPPORTED", "CONTRADICTED", "INSUFFICIENT_EVIDENCE"
TEXT = re.compile(r"Exactly one (ClassDef|FunctionDef|AsyncFunctionDef) ([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+) in ([A-Za-z_]\w*(?:/[A-Za-z_]\w*)*\.py)\.",re.ASCII)
LIMITS = {"depth":4, "leaves":8, "bytes":8192, "children":6}
def key(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)

def normalize_probe(probe, paths):
    if not isinstance(probe,dict) or set(probe)!={"path","claim"}:
        raise ValueError("INVALID_PROBE")
    path,claim=probe["path"],probe["claim"]
    if not isinstance(path,str) or path not in paths or not isinstance(claim,dict):
        raise ValueError("INELIGIBLE_PROBE")
    claim=claim.copy()
    if (claim.get("kind")=="import" and "module" in claim and claim["module"] is None
            and type(claim.get("level")) is int and claim["level"]>0):
        claim["module"]=""
    if claim.get("kind")=="implementation":
        from .implementation import validate
        validate(claim)
    elif predicate_error(claim):
        raise ValueError("INVALID_PREDICATE")
    name=module_name(path)
    subject=claim.get("qualified",claim.get("scope"))
    if not name or (subject!=name and not subject.startswith(name+".")):
        raise ValueError("WRONG_FILE_MODULE")
    return {"path":path,"claim":claim}

def translate(text, paths=()):
    match=TEXT.fullmatch(text) if isinstance(text,str) else None
    if match:
        node,name,path=match.groups()
        return {"path":path,"claim":{"kind":"symbol","node":node,"qualified":name}}
    from .implementation import translate_zero
    return translate_zero(text,paths) or {"open":text}

def plan(task,paths):
    # The public task envelope is separate from the bounded expression grammar.
    declared=[n for n in ("expression","predicates","predicate") if n in task]
    if len(declared)>1 or (declared and "declared_subclaims" in task):
        raise ValueError("CONFLICTING_INPUTS")
    tree=(task[declared[0]] if declared else translate(task.get("text"),task.get("paths") or paths))
    if declared==["predicates"]:
        tree={"operator":"AND","claims":tree}
    hints=task.get("declared_subclaims",[])
    if not isinstance(hints,list) or len(hints)>LIMITS["leaves"]:
        raise ValueError("SUBCLAIM_LIMIT")
    # Bound the request before validation and use the same canonical bytes for grouping.
    from pgopcore.agent_session import bounded_request_frame
    if len(bounded_request_frame({"tree":tree,"hints":hints}))>LIMITS["bytes"]:
        raise ValueError("EXPRESSION_BYTE_LIMIT")
    leaves=[]
    def walk(node,depth):
        if depth>LIMITS["depth"] or not isinstance(node,dict):
            raise ValueError("EXPRESSION_DEPTH_OR_TYPE")
        if set(node)=={"operator","claims"}:
            op,children=node["operator"],node["claims"]
            if op not in ("AND","OR","NOT") or not isinstance(children,list) or not 1<=len(children)<=LIMITS["children"]:
                raise ValueError("INVALID_OPERATOR_OR_ARITY")
            if op=="NOT" and (len(children)!=1 or not isinstance(children[0],dict)
                                or not isinstance(children[0].get("claim"),dict) or children[0]["claim"].get("kind")!="import"):
                raise ValueError("NEGATION_REQUIRES_EXACT_IMPORT")
            return {"operator":op,"claims":[walk(child,depth+1) for child in children]}
        if len(leaves)>=LIMITS["leaves"]:
            raise ValueError("LEAF_LIMIT")
        if set(node)=={"open"}:
            if not isinstance(node["open"],str) or not node["open"].strip() or len(node["open"])>1200:
                raise ValueError("INVALID_OPEN_LEAF")
            translated=translate(node["open"],task.get("paths") or paths)
            leaf=({"probe":normalize_probe(translated,paths)} if "claim" in translated else node.copy())
        else:
            leaf={"probe":normalize_probe(node,paths)}
        leaves.append(leaf)
        return {"leaf":len(leaves)-1}
    compiled=walk(tree,0)
    if hints and (len(leaves)!=1 or "open" not in leaves[0]):
        raise ValueError("HINTS_REQUIRE_OPEN_PROPOSITION")
    if len(hints)+len(leaves)>LIMITS["leaves"]:
        raise ValueError("LEAF_LIMIT")
    return {"tree":compiled,"leaves":leaves,"hints":[normalize_probe(h,paths) for h in hints]}

def truth(operator,values):
    if not values or any(v not in (S,C,U) for v in values):
        raise ValueError("INVALID_OPERANDS")
    if operator=="NOT" and len(values)==1:
        return {S:C,C:S,U:U}[values[0]]
    if operator=="AND":
        return C if C in values else S if all(v==S for v in values) else U
    if operator=="OR":
        return S if S in values else C if all(v==C for v in values) else U
    raise ValueError("INVALID_OPERATOR")

def evaluate(plan, admitted, current, model=None):
    """Recompute on every call. Model inputs can fill only numbered open leaves."""
    model=model or {}
    leaves=[]; stale=False; pending=[]
    for i,spec in enumerate(plan["leaves"]):
        if "probe" in spec:
            row=admitted.get(key(spec["probe"]))
            if row is None:
                leaves.append({"verdict":U,"source":"UNACCREDITED","probe":spec["probe"]})
                continue
            pin=current(row)
            if not pin.get("current"):
                stale=True
                leaves.append({"verdict":U,"source":"STALE","freshness":pin})
                continue
            leaves.append({"verdict":row["verdict"],"source":"ENGINE","receipt_id":row["receipt_id"],
               "probe":spec["probe"],"capture":row["capture"],"reason":row["reason"],"evidence":row["evidence"],
               "absence":row["absence"],"freshness":pin,"line_hashes":row["evidence_lines_sha256"]})
            if "derivation" in row:
                leaves[-1]["derivation"]=row["derivation"]
        else:
            answer=model.get(i)
            if answer is None:
                pending.append(i)
            leaves.append({"source":"MODEL" if answer else "PENDING","verdict":answer["verdict"] if answer else U,
                           "evidence":answer.get("evidence",[]) if answer else [],"question":spec["open"]})
    def fold(node):
        if "leaf" in node:
            i=node["leaf"]; return leaves[i]["verdict"],[i]
        parts=[fold(child) for child in node["claims"]]
        op=node["operator"]; verdict=truth(op,[v for v,_ in parts])
        decisive=C if op=="AND" else S if op=="OR" else None
        proof=(next(ids for v,ids in parts if v==decisive) if verdict==decisive
               else [i for _,ids in parts for i in ids])
        return verdict,proof
    verdict,proof=fold(plan["tree"])
    sources={leaves[i]["source"] for i in proof}
    if stale:
        verdict,mode,proof=U,"BLOCKED",[]
    elif sources=={"ENGINE"}:
        mode="DETERMINISTIC"
    elif "MODEL" in sources:
        mode="HYBRID" if "ENGINE" in sources else "OPEN"
    elif "PENDING" in sources:
        mode="HYBRID_PENDING" if any(v["source"]=="ENGINE" for v in leaves) else "OPEN_PENDING"
    else:
        mode="BLOCKED"
    return {"verdict":verdict,"mode":mode,"proof":proof,"leaves":leaves,
            "pending":[i for i in pending if i in proof and not stale],"scope":"INDIVIDUAL_REGISTERED_CAPTURES"}

def requested_probes(plans):
    return {key(p):p for plan in plans for p in
            [*(leaf["probe"] for leaf in plan["leaves"] if "probe" in leaf),*plan["hints"]]}
