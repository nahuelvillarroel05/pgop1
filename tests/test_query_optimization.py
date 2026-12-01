"""Publication and reconstruction contracts for Linux closed-query composition."""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from pgopcore.agent_session import AgentSession
from pgopcore.experimental_l8 import api


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux profile")
class ClosedPlanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=os.getenv("PGOP_TEST_TMP"))
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        (self.root / "shade.py").write_text("def ink():\n    return 3\n\ndef hue():\n    return 1\n")
        self.session = self.enterContext(AgentSession(self.root, sources=["shade.py"]))
        self.resolver = api.AutonomousResolver(self.session)

    def probe(self, name):
        return {"path": "shade.py", "claim": {"kind": "symbol", "qualified": "shade." + name,
                                             "node": "FunctionDef"}}

    def test_shared_receipt_validates_each_distinct_predicate(self):
        ink, hue = self.probe("ink"), self.probe("hue")
        calls = []
        original = api._Wire.tool
        def record(wire, op, args):
            calls.append((op, len(args.get("claims", []))))
            return original(wire, op, args)
        with patch.object(api._Wire, "tool", record):
            answer = self.resolver.resolve([ink, hue, ink])
        self.assertEqual(answer["verdict"], "SUPPORTED")
        self.assertEqual([row["probe"] for row in answer["leaves"]], [ink, hue, ink])
        self.assertTrue(all(row["freshness"]["current"] for row in answer["leaves"]))
        self.assertEqual(calls, [("verify_claims", 2), ("get_evidence", 0)] * 2)

    def test_generation_changed_immediately_before_release(self):
        evaluate = api.evaluate
        def changed(*args):
            result = evaluate(*args)
            self.session.revoke_source("shade.py")
            self.session.authorize_source("shade.py")
            return result
        with patch.object(api, "evaluate", changed):
            answer = self.resolver.resolve(self.probe("ink"))
        self.assertEqual((answer["verdict"], answer["reason"]),
                         ("INSUFFICIENT_EVIDENCE", "SOURCE_AUTHORIZATION_CHANGED"))
