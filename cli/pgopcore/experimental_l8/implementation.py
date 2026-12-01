"""Bounded implementation claims derived from an accredited lexical declaration."""
import ast
import re
from hashlib import sha256

from ..runtime.candidate.static_ast_v2 import DECLARATIONS
from .evidence import canonical, hash_bytes, module, witness_coordinates
from .lexical import analyze

VERSION = "pgop.implementation.v1"
U, S, C = "INSUFFICIENT_EVIDENCE", "SUPPORTED", "CONTRADICTED"
FORMS = {"condition", "return", "raise", "call", "operator"}
BOUNDARIES = (*DECLARATIONS, ast.Lambda, ast.ListComp, ast.DictComp, ast.SetComp, ast.GeneratorExp)
OPERATORS = (ast.BinOp, ast.BoolOp, ast.UnaryOp, ast.Compare)
ZERO = re.compile(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+) always returns zero, including when the byte order mark is present\.", re.ASCII)

def expression(text):
    if not isinstance(text, str) or not 0 < len(text.encode("utf8")) <= 256:
        raise ValueError("EXPRESSION_SIZE")
    try:
        node = ast.parse(text, mode="eval").body
    except (SyntaxError, ValueError, RecursionError) as exc:
        raise ValueError("INVALID_EXPRESSION") from exc
    if sum(1 for _ in ast.walk(node)) > 64:
        raise ValueError("EXPRESSION_NODE_LIMIT")
    return node

def validate(claim):
    scope = claim.get("scope")
    if not isinstance(scope, str) or not all(p.isidentifier() for p in scope.split(".")):
        raise ValueError("INVALID_IMPLEMENTATION_SCOPE")
    form = claim.get("form")
    if form == "return_dict_entry":
        if set(claim) != {"kind", "scope", "form", "field", "expr"}:
            raise ValueError("INVALID_IMPLEMENTATION_FIELDS")
        field = claim["field"]
        if not isinstance(field, str) or not 0 < len(field.encode("utf-8")) <= 128:
            raise ValueError("INVALID_RETURN_MAPPING_FIELD")
        expression(claim["expr"])
        return
    if form == "always_zero":
        if set(claim) != {"kind", "scope", "form"}:
            raise ValueError("INVALID_IMPLEMENTATION_FIELDS")
        return
    if form not in FORMS or not {"kind","scope","form","expr"} <= set(claim) <= {
            "kind","scope","form","expr","branch","before_return"}:
        raise ValueError("INVALID_IMPLEMENTATION_FIELDS")
    expr = expression(claim["expr"])
    if form=="call" and not isinstance(expr, ast.Call) or form=="operator" and not isinstance(expr, OPERATORS):
        raise ValueError("EXPRESSION_FORM_MISMATCH")
    if "branch" in claim:
        branch = claim["branch"]
        if not isinstance(branch, dict) or set(branch)!={"test","arm"} or branch["arm"] not in ("body","orelse"):
            raise ValueError("INVALID_BRANCH")
        expression(branch["test"])
    if "before_return" in claim:
        expression(claim["before_return"])

def translate_zero(text, paths):
    match = ZERO.fullmatch(text) if isinstance(text,str) else None
    if match:
        name, function = match[1].rsplit(".",1)
        matches = [p for p in paths if module(p)==name or module(p).endswith("."+name)]
        if len(matches)==1:
            p, = matches
            return {"path":p, "claim":{"kind":"implementation","scope":module(p)+"."+function,"form":"always_zero"}}

def anchor(probe):
    return {"path":probe["path"], "claim":{"kind":"symbol", "qualified":probe["claim"]["scope"]}}

def shape(node):
    return ast.dump(node, include_attributes=False) if node is not None else None

def docstring(stmt):
    return isinstance(stmt,ast.Expr) and isinstance(stmt.value,ast.Constant) and isinstance(stmt.value.value,str)

def zero_counterexample(tree, fn):
    # Model one concrete ordinary CPython environment. Reject additional import-time behavior.
    imports = []
    for stmt in tree.body:
        if docstring(stmt):
            continue
        if isinstance(stmt,ast.ImportFrom) and stmt.module=="codecs" and stmt.level==0 and len(stmt.names)==1:
            alias,=stmt.names
            if alias.name=="BOM_UTF8" and alias.asname is None:
                imports.append(stmt)
                continue
        if not isinstance(stmt,ast.FunctionDef) or stmt.name in ("len","BOM_UTF8","__builtins__") or stmt.decorator_list or stmt.returns or stmt.type_params:
            return None
        a=stmt.args
        if a.defaults or any(a.kw_defaults) or any(arg.annotation for arg in
                [*a.posonlyargs,*a.args,*a.kwonlyargs,*([a.vararg] if a.vararg else []),*([a.kwarg] if a.kwarg else [])]):
            return None
    a=fn.args
    arguments=[*a.posonlyargs,*a.args]
    if fn not in tree.body or len(imports)!=1 or len(arguments)!=1 or a.vararg or a.kwarg or a.kwonlyargs:
        return None
    name=arguments[0].arg
    if name in ("len","BOM_UTF8"):
        return None
    body=fn.body[1:] if docstring(fn.body[0]) else fn.body
    if len(body)!=1 or not isinstance(body[0],ast.Return):
        return None
    ret,=body
    expected=expression(f"len(BOM_UTF8) if {name}.startswith(BOM_UTF8) else 0")
    if shape(ret.value)!=shape(expected):
        return None
    return [("constant_import",imports[0]),("return",ret),("condition",ret.value.test),("selected_value",ret.value.body)]

def syntactic_match(fn, claim):
    """Only executable body syntax in this scope. Branch/order select direct suite members."""
    form = claim["form"]
    target = shape(expression(claim["expr"]))
    arm = claim.get("branch")
    test = shape(expression(arm["test"])) if arm else None
    later = shape(expression(claim["before_return"])) if "before_return" in claim else None

    def inspect(node, owner, suite, position, condition, branch_arm):
        if isinstance(node, BOUNDARIES):
            return None
        matched = ((form=="return" and isinstance(node,ast.Return) and shape(node.value)==target)
                or (form=="raise" and isinstance(node,ast.Raise) and shape(node.exc)==target)
                or (form=="condition" and isinstance(node,ast.If) and shape(node.test)==target)
                or (form=="call" and isinstance(node,ast.Call) and shape(node)==target)
                or (form=="operator" and isinstance(node,OPERATORS) and shape(node)==target))
        if matched and (not arm or condition is not None and branch_arm==arm["arm"] and shape(condition.test)==test):
            after = next((s for s in suite[position+1:] if isinstance(s,ast.Return) and shape(s.value)==later),None) if later else None
            if not later or after is not None:
                parts=[]
                if arm:
                    parts.extend([("branch_condition",condition.test),("branch_"+branch_arm,owner)])
                if later:
                    parts.extend([("earlier_statement",owner),("later_return",after)])
                parts.append((form,node.test if form=="condition" else node))
                return parts
        for field, value in ast.iter_fields(node):
            if isinstance(value,list):
                for i,child in enumerate(value):
                    if not isinstance(child,ast.AST):
                        continue
                    if isinstance(child,ast.stmt):
                        is_arm = isinstance(node,ast.If) and field in ("body","orelse")
                        hit=inspect(child,child,value,i,node if is_arm else None,field)
                    else:
                        hit=inspect(child,owner,suite,position,condition,branch_arm)
                    if hit:
                        return hit
            elif isinstance(value,ast.AST):
                hit=inspect(value,owner,suite,position,condition,branch_arm)
                if hit:
                    return hit
        return None

    for i,stmt in enumerate(fn.body):
        hit=inspect(stmt,stmt,fn.body,i,None,None)
        if hit:
            return hit
    return []

def returned_mapping(fn, claim):
    """Compare one literal key and its own value in the sole returned dict."""
    body = fn.body[1:] if docstring(fn.body[0]) else fn.body
    if fn.decorator_list or len(body) != 1 or not isinstance(body[0], ast.Return):
        return None
    mapping = body[0].value
    if not isinstance(mapping, ast.Dict):
        return None
    entries = {}
    for key, value in zip(mapping.keys, mapping.values, strict=True):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str) or key.value in entries:
            return None
        entries[key.value] = key, value
    if claim["field"] not in entries:
        return C, "FIELD_ABSENT", [("returned_mapping", mapping)]
    key, value = entries[claim["field"]]
    roles = [("field_key", key), ("field_value", value)]
    if shape(value) == shape(expression(claim["expr"])):
        return S, "FIELD_VALUE_MATCH", roles
    return C, "FIELD_VALUE_DIFFERS", roles


def derive(probe, anchor_row, raw, cache):
    """A derived witness has its own digest and retains the native declaration receipt."""
    c = probe["claim"]
    path = probe["path"]
    if anchor_row["verdict"]!=S or hash_bytes(raw)!=anchor_row["capture"]["sha256"]:
        return None, "UNIQUE_CURRENT_FUNCTION_REQUIRED"
    ident=(path,anchor_row["capture"]["sha256"])
    if len(raw)>65536:
        return None, "IMPLEMENTATION_BYTE_LIMIT"
    if ident not in cache:
        cache[ident]=analyze(raw,module(path))
    index, error=cache[ident]
    if index is None:
        return None, error
    hits=[n for q,_,n,_ in index.names if q==c["scope"]]
    if len(hits)!=1 or not isinstance(hits[0],(ast.FunctionDef,ast.AsyncFunctionDef)):
        return None, "UNIQUE_CURRENT_FUNCTION_REQUIRED"
    fn,=hits
    if sum(1 for _ in ast.walk(fn))>2048:
        return None, "IMPLEMENTATION_BUDGET"
    span, declaration = witness_coordinates(raw, anchor_row["capture"], cache)
    coordinates=declaration(fn)
    expected={e["role"]:[e["start"],e["end"]] for e in anchor_row["engine_evidence"]}
    if any(coordinates[k+"_span"]!=expected.get(k) for k in ("declaration","identifier")):
        return None, "DECLARATION_ANCHOR_MISMATCH"
    rule = VERSION
    if c["form"] == "return_dict_entry":
        match = returned_mapping(fn, c)
        if match is None:
            return None, "UNSUPPORTED_RETURN_MAPPING"
        verdict, reason, roles = match
        rule = "pgop.return-dict-entry.v1"
    elif c["form"]=="always_zero":
        roles=zero_counterexample(index.tree,fn)
        if not roles:
            return None, "COUNTEREXAMPLE_UNPROVEN"
        verdict, reason=C,"CONCRETE_BYTES_COUNTEREXAMPLE"
    else:
        roles=syntactic_match(fn,c)
        verdict,reason=(S,"SYNTAX_PRESENT") if roles else (C,"COMPLETE_SCOPE_NO_MATCH")
    witnesses=[]
    def add(role,bounds):
        start,end=bounds
        if not 0<=start<end<=len(raw):
            raise ValueError("INVALID_WITNESS_COORDINATES")
        witnesses.append(dict(role=role,start=start,end=end,sha256=hash_bytes(raw[start:end])))
    add("function_identifier",coordinates["identifier_span"])
    add("inspected_declaration",coordinates["declaration_span"])
    for role,node in roles:
        add(role,span(node))
    breaks=raw.splitlines(keepends=True)
    intervals=list(anchor_row["evidence"])
    for _,node in roles:
        interval=[path,node.lineno,node.end_lineno]
        if interval not in intervals:
            intervals.append(interval)
    if any(b-a>=4 for _,a,b in intervals) or sum(b-a+1 for _,a,b in intervals)>10:
        return None, "IMPLEMENTATION_WITNESS_BUDGET"
    hashes=[dict(path=p,first=a,last=b,sha256=hash_bytes(b"".join(breaks[a-1:b]))) for p,a,b in intervals]
    proof=dict(rule=rule, predicate=probe, receipt_id=anchor_row["receipt_id"],
               capture_id=anchor_row["capture"]["capture_id"], source_sha256=ident[1], verdict=verdict,
               reason=reason, intervals=witnesses)
    if c["form"]=="always_zero":
        proof["counterexample"]={"argument_type":"builtins.bytes","hex":"efbbbf","return_integer":3,
            "assumptions":["ordinary CPython builtins","standard codecs.BOM_UTF8","module bindings as declared"]}
    proof["sha256"]=sha256(canonical(proof)).hexdigest()
    return {**anchor_row,"predicate":probe,"reason":reason,"verdict":verdict,
            "evidence":intervals,"evidence_lines_sha256":hashes,
            "derivation":proof,"anchor_row":anchor_row}, None
