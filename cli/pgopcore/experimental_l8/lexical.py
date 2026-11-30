"""The L7 conventional index, reused solely for evidence retrieval."""
import ast

class StaticIndex(ast.NodeVisitor):
    def __init__(self, module):
        self.scope=[module]
        self.ancestors=[]
        self.names=[]
        self.imports=[]

    def visit_FunctionDef(self, node):
        name=".".join([*self.scope,node.name])
        self.names.append((name,type(node).__name__,node,tuple(self.ancestors)))
        self.scope.append(node.name)
        self.ancestors.append(node.lineno)
        self.generic_visit(node)
        self.ancestors.pop()
        self.scope.pop()

    visit_AsyncFunctionDef=visit_ClassDef=visit_FunctionDef

    def visit_Import(self, node):
        module=getattr(node,"module",None)
        level=getattr(node,"level",0)
        self.imports.extend((".".join(self.scope),module,level,a.name,a.asname,node) for a in node.names)

    visit_ImportFrom=visit_Import

def analyze(raw, module, unit_nodes=None):
    try:
        tree=ast.parse(raw.decode("utf-8-sig"))
        if unit_nodes is not None and any(sum(1 for _ in ast.walk(n))>unit_nodes for n in tree.body):
            return None, "UNIT_NODE_LIMIT"
        index=StaticIndex(module)
        index.tree=tree
        index.visit(tree)
    except (SyntaxError,UnicodeError,ValueError,RecursionError):
        return None, "UNPARSEABLE"
    return index, None
