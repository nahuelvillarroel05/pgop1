"""Reconstitute a finite structural AST from bound offsets for the existing projector."""
import ast
import bisect
import keyword

EXTRACTOR="littrs-ruff-0.6.2/pgopcore-ir1"
CHECKED_EXTRACTOR=EXTRACTOR+"+CPython.ast+compile"
MAX_ROWS=8192
def tree(raw, rows, budgets):
    """Require exact CPython structure and locations before any native projection."""
    if type(raw) is not bytes or len(raw)>min(32768,budgets["bytes"]):
        raise ValueError("IR source size")
    candidate = _structure(raw, rows, budgets)
    reference = ast.parse(raw, filename="<registered-source>", mode="exec")
    compile(reference, "<registered-source>", "exec", dont_inherit=True, optimize=0)
    if not ast.compare(candidate, reference, compare_attributes=True):
        raise ValueError("IR differs from compiled CPython source")
    return candidate


def _structure(raw, rows, budgets):
    if not isinstance(rows,list) or len(rows)>min(MAX_ROWS,budgets["nodes"]):
        raise ValueError("IR size")
    starts=[3 if raw.startswith(b"\xef\xbb\xbf") else 0]
    starts.extend(i+1 for i,c in enumerate(raw) if c==10)
    groups=[[] for _ in range(len(rows)+1)]
    depth=[0]
    for idx,row in enumerate(rows,1):
        if not isinstance(row,list) or len(row)!=7: raise ValueError("IR row")
        kind,p,a,z,s,t,aux=row
        if not isinstance(kind,str) or any(type(x) is not int for x in row[1:]) or not 0<=p<idx or not starts[0]<=a<z<=len(raw) or not (s==t==0 or a<=s<t<=z):
            raise ValueError("IR range or parent")
        if p and not (rows[p-1][2]<=a<z<=rows[p-1][3]): raise ValueError("IR containment")
        level=depth[p]+1
        if level>48: raise ValueError("IR depth")
        depth.append(level)
        groups[p].append(idx)
    # Missing statement records must never become a complete empty scope.
    def suite_bytes(indices, begin, end):
        cursor=begin
        for j in indices:
            start,stop=rows[j-1][2:4]
            if start<cursor or raw[cursor:start].strip(): raise ValueError("IR omitted statement bytes")
            cursor=stop
        if raw[cursor:end].strip(): raise ValueError("IR unaccounted suite suffix")
    suite_bytes(groups[0],starts[0],len(raw))
    def make(i):
        kind,p,a,z,s,t,aux=rows[i-1]
        name=raw[s:t].decode("ascii") if t else None
        if name is not None and (not name.isidentifier() or keyword.iskeyword(name) or len(name)>120):
            raise ValueError("IR identifier")
        children=[make(j) for j in groups[i]]
        if aux and not (kind=="BinOp" and aux==1 or kind=="ImportFrom" and 1<=aux<=8):
            raise ValueError("IR aux")
        if kind in ("ClassDef","FunctionDef","AsyncFunctionDef") and name is not None:
            args=children[:1] if children and isinstance(children[0],ast.arg) else []
            body=children[len(args):]
            if not body or not all(isinstance(x,ast.stmt) for x in body): raise ValueError("IR suite")
            members=groups[i][len(args):]
            header=raw[a:rows[members[0]-1][2]]
            colon=header.find(b":")
            if colon<0 or header[:s-a].split()!=({"ClassDef":[b"class"],"FunctionDef":[b"def"],
                "AsyncFunctionDef":[b"async",b"def"]}[kind]): raise ValueError("IR declaration header")
            suite_bytes(members,a+colon+1,z)
            if kind=="ClassDef" and not args:
                n=ast.ClassDef(name=name,bases=[],keywords=[],body=body,decorator_list=[],type_params=[])
            elif kind!="ClassDef":
                cls=ast.AsyncFunctionDef if kind=="AsyncFunctionDef" else ast.FunctionDef
                n=cls(name=name,args=ast.arguments(posonlyargs=[],args=args,kwonlyargs=[],kw_defaults=[],defaults=[]),
                      body=body,decorator_list=[],returns=None,type_comment=None,type_params=[])
            else: raise ValueError("IR class")
        elif kind in ("arg","Name","as") and name is not None and not children and (s,t)==(a,z):
            if kind=="as": return name
            n=ast.arg(arg=name) if kind=="arg" else ast.Name(id=name,ctx=ast.Load())
        elif kind=="Int" and not children and raw[a:z].isdigit() and z-a<=9: n=ast.Constant(value=int(raw[a:z]))
        elif kind=="Pass" and not children and raw[a:z]==b"pass": n=ast.Pass()
        elif kind=="Return" and len(children)<=1 and all(isinstance(x,ast.expr) for x in children):
            n=ast.Return(value=next(iter(children),None))
        elif kind=="BinOp" and len(children)==2 and all(isinstance(x,ast.expr) for x in children):
            n=ast.BinOp(left=children[0],op=ast.Mult() if aux else ast.Add(),right=children[1])
        elif kind=="Call" and 1<=len(children)<=3 and isinstance(children[0],ast.Name) and all(isinstance(x,ast.expr) for x in children):
            n=ast.Call(func=children[0],args=children[1:],keywords=[])
        elif kind=="alias" and name is not None and len(children)<=1 and all(isinstance(x,str) for x in children):
            n=ast.alias(name=name,asname=next(iter(children),None))
        elif kind in ("Import","ImportFrom") and len(children)==1 and isinstance(children[0],ast.alias):
            if kind=="ImportFrom" and name is None: raise ValueError("IR import")
            n=ast.Import(names=children) if kind=="Import" else ast.ImportFrom(module=name,names=children,level=aux)
        else: raise ValueError("IR kind or arity")
        line=bisect.bisect_right(starts,a)
        end=bisect.bisect_right(starts,z-1)
        n.lineno,n.col_offset=line,a-starts[line-1]
        n.end_lineno,n.end_col_offset=end,z-starts[end-1]
        return n
    body=[make(i) for i in groups[0]]
    if not all(isinstance(n,ast.stmt) for n in body): raise ValueError("IR module")
    return ast.Module(body=body,type_ignores=[])

