import unittest

from pgopcore import structural_index as index
from pgopcore.runtime.candidate import static_ast_v2 as ast_v2
from pgopcore.structural_claims import verify


def facts(path, source, **budgets):
    raw = source.encode("utf-8")
    report = ast_v2.analyze_captured(raw,path,ast_v2.digest(raw),structural=True,budgets=budgets)
    return index.project_facts(report,index.module_name(path)), raw


class StructuralTests(unittest.TestCase):
    def test_spans_and_logical_identity_survive_line_shift(self):
        text = "\ufeff# café\r\n@deco\r\nasync def niño():\r\n    class Inner: pass\r\n"
        before, raw = facts("pkg/m.py",text)
        after, _ = facts("pkg/m.py",text.replace("# café","# café\r\n# extra"))
        self.assertEqual([d["logical_id"] for d in before["declarations"]],
                         [d["logical_id"] for d in after["declarations"]])
        first = before["declarations"][0]
        self.assertNotEqual(first["id"],after["declarations"][0]["id"])
        self.assertEqual(raw[slice(*first["identifier_span"])],"niño".encode())
        self.assertEqual(raw[slice(*first["declaration_span"])],text[text.index("@"):].rstrip().encode())
        self.assertEqual(before["declarations"][1]["parent"],"pkg.m.niño")

    def test_graph_targets_and_shadowing(self):
        src = "from .local import t as alias\nimport pkg.local as item\nif enabled: import pkg.local\n"
        files = {p:facts(p,s)[0] for p,s in [("pkg/__init__.py",""),("pkg/local.py","def t(): pass"),
                                               ("pkg/main.py",src)]}
        index.resolve_imports(files,files)
        imports = files["pkg/main.py"]["relations"]
        self.assertEqual([r["resolution"] for r in imports],["RESOLVED_STATIC","RESOLVED_STATIC","AMBIGUOUS"])
        index.resolve_imports(files,[*files,"pkg/local/__init__.py"])
        self.assertEqual(imports[0]["resolution"],"AMBIGUOUS")
        shadow = "def f(): pass\ndef g(f): f()\n"
        data,_ = facts("m.py",shadow)
        call, = [r for r in data["relations"] if r["kind"] == "calls"]
        self.assertEqual(call["resolution"],"UNRESOLVED")

    def test_no_decision_on_incomplete_scope(self):
        for budgets in ({"nodes":3},{"unit_nodes":1},{"output_bytes":12}):
            data, raw = facts("m.py","def f(): pass\ndef g(): f()\n",**budgets)
            answer = verify({"kind":"symbol","qualified":"m.missing"},data,raw,{"coverage":data["coverage"]})
            self.assertEqual(answer["verdict"],"INSUFFICIENT_EVIDENCE")
            self.assertFalse(answer["evidence"])

    def test_implicit_and_mangled_class_names_stay_unresolved(self):
        src = "def __measure(): pass\ndef __class__(): pass\nclass Gauge:\n def f(self): __measure(); __class__()\n"
        data, _ = facts("m.py",src)
        calls = [r for r in data["relations"] if r["kind"] == "calls"]
        self.assertEqual([r["resolution"] for r in calls],["UNRESOLVED","UNRESOLVED"])

    def test_import_uses_written_unicode_spelling(self):
        source = "from ｍodule import ｆ as ｘ\n"
        data,raw = facts("m.py",source)
        env = {"coverage":data["coverage"]}
        query = {"kind":"import","scope":"m","module":"ｍodule","level":0,"name":"ｆ","alias":"ｘ"}
        self.assertEqual(verify(query,data,raw,env)["verdict"],"SUPPORTED")
        self.assertEqual(verify({**query,"module":"module","name":"f","alias":"x"},data,raw,env)["verdict"],
                         "CONTRADICTED")

    def test_partial_unit_does_not_resolve_an_omitted_endpoint(self):
        data,_ = facts("m.py","def big():\n" + " x=1\n"*20 + "def g(): big()\n",unit_nodes=8)
        self.assertEqual(data["coverage"]["status"],"PARTIAL")
        call, = [r for r in data["relations"] if r["kind"] == "calls"]
        self.assertIn(call["to_id"],data["omitted_units"])
        self.assertEqual(call["resolution"],"UNRESOLVED")

    def test_lexical_names_and_scopes_use_python_identifier_identity(self):
        data,raw = facts("s.py","def Kit():\n import math\n")
        env = {"coverage":data["coverage"]}
        for spelling in ("s.Kit","s.Kit"):
            location = {"kind":"location","qualified":spelling,"start":4,"end":9}
            self.assertEqual(verify(location,data,raw,env)["verdict"],"SUPPORTED")
            clause = {"kind":"import","scope":spelling,"module":None,"level":0,"name":"math","alias":None}
            self.assertEqual(verify(clause,data,raw,env)["verdict"],"SUPPORTED")

    def test_mangled_local_can_shadow_a_spelled_module_name(self):
        src = "def _Gauge__f(): pass\nclass Gauge:\n def g(self):\n  __f = lambda: 0\n  _Gauge__f()\n"
        data,_ = facts("m.py",src)
        call, = [r for r in data["relations"] if r["kind"] == "calls"]
        self.assertEqual(call["resolution"],"UNRESOLVED")

    def test_duplicate_requires_discriminant(self):
        data, raw = facts("m.py","if enabled:\n def f(): pass\nelse:\n def f(): pass\n")
        query = {"kind":"location","qualified":"m.f"}
        context = {"coverage":data["coverage"]}
        self.assertEqual(verify(query,data,raw,context)["verdict"],"INSUFFICIENT_EVIDENCE")
        start,end = data["declarations"][1]["identifier_span"]
        result = verify({**query,"start":start,"end":end},data,raw,context)
        self.assertEqual(result["verdict"],"SUPPORTED")
        self.assertEqual(result["evidence"][0]["sha256"],ast_v2.digest(b"f"))
