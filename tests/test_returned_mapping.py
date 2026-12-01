import hashlib
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from pgopcore.agent_session import AgentSession
from pgopcore.experimental_l8 import AutonomousResolver


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "qualified Linux profile")
class ReturnedMappingTests(unittest.TestCase):
    def resolve_source(self, body, field="offset", expr="end - 1", prefix=""):
        with tempfile.TemporaryDirectory(dir=os.getenv("PGOP_TEST_TMP")) as folder:
            source = (prefix + "def locate(end):\n" + body).encode()
            Path(folder, "sample.py").write_bytes(source)
            with AgentSession(Path(folder), sources=["sample.py"]) as session:
                result = AutonomousResolver(session).resolve({"path": "sample.py", "claim": {
                    "kind": "implementation", "scope": "sample.locate", "form": "return_dict_entry",
                    "field": field, "expr": expr}})
        return result, source

    def test_witnesses_bind_to_field_and_its_value(self):
        result, raw = self.resolve_source("    return {'café': end, 'offset': end - 1}\n")
        self.assertEqual(result["verdict"], "SUPPORTED")
        proof = result["leaves"][0]["derivation"]
        self.assertEqual(proof["reason"], "FIELD_VALUE_MATCH")
        fragments = {}
        for part in proof["intervals"]:
            fragment = raw[part["start"]:part["end"]]
            self.assertEqual(hashlib.sha256(fragment).hexdigest(), part["sha256"])
            fragments[part["role"]] = fragment
        self.assertEqual(fragments["field_key"], b"'offset'")
        self.assertEqual(fragments["field_value"], b"end - 1")

    def test_value_on_another_key_and_missing_key(self):
        body = "    return {'offset': end, 'last': end - 1}\n"
        for field, reason in (("offset", "FIELD_VALUE_DIFFERS"), ("other", "FIELD_ABSENT")):
            with self.subTest(field=field):
                result, _ = self.resolve_source(body, field)
                self.assertEqual(result["verdict"], "CONTRADICTED")
                self.assertEqual(result["leaves"][0]["derivation"]["reason"], reason)

    def test_unproven_return_shapes_abstain(self):
        sources = [
            ("    return {'offset': end, 'offset': end - 1}\n", ""),
            ("    return {'offset': end - 1, **kwargs}\n", ""),
            ("    return {name: end - 1}\n", ""),
            ("    if end:\n        return {'offset': end - 1}\n    return {}\n", ""),
            ("    return {'offset': end - 1}\n", "@memoize\n"),
        ]
        for body, prefix in sources:
            with self.subTest(body=body, prefix=prefix):
                result, _ = self.resolve_source(body, prefix=prefix)
                self.assertEqual(result["verdict"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(result["unresolved_predicates"][0]["reason"], "UNSUPPORTED_RETURN_MAPPING")

    def test_invalid_field_is_rejected(self):
        for field in ("", None, "á" * 65):
            with self.subTest(field=field):
                result, _ = self.resolve_source("    return {}\n", field=field)
                self.assertEqual(result["verdict"], "INSUFFICIENT_EVIDENCE")
                self.assertEqual(result["reason"], "INVALID_RETURN_MAPPING_FIELD")
