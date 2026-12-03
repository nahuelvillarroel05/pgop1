"""Bounded alternative counterproofs for simple, source-bound return/raise claims."""
import ast
from dataclasses import dataclass
from hashlib import sha256



@dataclass(frozen=True)
class Witness:
    path: str
    first: int
    last: int
    role: str
    session: str


def _value(node):
    return ast.dump(node, include_attributes=False)


def counterproof(*, path, source, source_sha256, claim, session, coverage, witnesses):
    """Validate an exhaustive differing statement in a small uniquely scoped grammar."""
    if (not session or len(source) > 262144 or sha256(source).hexdigest() != source_sha256
            or coverage != {path} or not witnesses or len(witnesses) > 32):
        return False
    if not isinstance(claim, dict) or not isinstance(claim.get("scope"), str):
        return False
    if set(claim) not in ({"kind", "scope", "form", "expr"}, {"kind", "scope", "form", "expr", "branch"}):
        return False
    if claim["kind"] != "implementation" or claim["form"] not in ("return", "raise"):
        return False
    try:
        module = ast.parse(source)
        expr = _value(ast.parse(claim["expr"], mode="eval").body)
        prefix, name = claim["scope"].rsplit(".", 1)
        if path != prefix.replace(".", "/") + ".py":
            return False
        # Restrict the proof to an unambiguous top-level plain definition.
        if len(module.body) != 1 or type(module.body[0]) is not ast.FunctionDef:
            return False
        function = module.body[0]
        if function.name != name or function.decorator_list:
            return False
        stmts = function.body
        if "branch" in claim:
            branch = claim["branch"]
            if set(branch) != {"test", "arm"} or branch["arm"] not in ("body", "orelse"):
                return False
            choices = [node for node in stmts if type(node) is ast.If]
            permitted = (ast.If, ast.Return, ast.Raise, ast.Pass)
            if len(choices) != 1 or any(type(n) not in permitted for n in stmts):
                return False
            node = choices[0]
            if _value(node.test) != _value(ast.parse(branch["test"], mode="eval").body):
                return False
            stmts = node.body if branch["arm"] == "body" else node.orelse
        kind, attr = (ast.Return, "value") if claim["form"] == "return" else (ast.Raise, "exc")
        if not stmts or any(type(node) is not kind or getattr(node, attr) is None for node in stmts):
            return False
        if any(_value(getattr(node, attr)) == expr for node in stmts):
            return False
        required = {line for node in stmts for line in range(node.lineno, node.end_lineno + 1)}
        points = set()
        for w in witnesses:
            if (w.path != path or w.session != session or w.role != "counterexample"
                    or type(w.first) is not int or type(w.last) is not int
                    or not 1 <= w.first <= w.last <= function.end_lineno):
                return False
            span = set(range(w.first, w.last + 1))
            if not span & required:
                return False
            points |= span
        return required <= points
    except (SyntaxError, TypeError, ValueError, RecursionError, MemoryError):
        return False
