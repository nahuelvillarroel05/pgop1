import io
from copy import deepcopy
import os
import tracemalloc
import unittest

from pgopcore.agent_session import AgentSession, bounded_request_frame
from pgopcore.minimal_verifier import MinimalVerifier
from pgopcore.resident import Resident, WorkerFailure
from pgopcore.runtime.candidate import resident_protocol as wire, static_ast_v2 as ast_v2


class ProtocolTests(unittest.TestCase):
    def test_large_integer_collections_stop_before_full_serialization(self):
        request = {"op": "session_status", "items": [10**2999] * 1024}
        with AgentSession() as api, MinimalVerifier(".") as minimal:
            tracemalloc.start()
            try:
                for result in (api.run(request, _wire_size=1), minimal.run(request)):
                    self.assertEqual(result["error"], "REQUEST_BYTE_LIMIT")
                self.assertLess(tracemalloc.get_traced_memory()[1], 512 << 10)
            finally:
                tracemalloc.stop()

    def test_exact_direct_frame_boundary(self):
        prefix = len(bounded_request_frame({"value": ""}))
        self.assertEqual(len(bounded_request_frame({"value": "a" * (16384-prefix)})), 16384)
        with self.assertRaisesRegex(ValueError, "REQUEST_BYTE_LIMIT"):
            bounded_request_frame({"value": "a" * (16385-prefix)})

    def test_complete_inventory_and_evidence_spans(self):
        raw = b"class Outer:\n    def f(self):\n        import math\n"
        report = ast_v2._analyze(raw, "x.py", ast_v2.digest(raw), ast_v2._budgets(None), True)
        def validate(value):
            value.pop("snapshot_id")
            ast_v2._validate_report(ast_v2._finish(value), report["parser"], raw=raw)
        validate(deepcopy(report))
        variants = {}
        missing = deepcopy(report)
        missing["declarations"].pop()
        missing["returned"] -= 1
        missing["total_detected"] -= 1
        variants["missing declaration"] = missing
        for name, field in (("no root", "units"), ("missing definition", "relations")):
            value = deepcopy(report)
            value[field].pop(0)
            variants[name] = value
        value = deepcopy(report)
        unit = value["units"][1]
        unit["parent_id"] = None
        value["declarations"][0]["parent_id"] = None
        variants["second root"] = value
        for name,span in (("outside bytes", [-1,5]), ("incorrect spelling", [0,5])):
            value = deepcopy(report)
            value["units"][1]["identifier_span"] = value["declarations"][0]["identifier_span"] = span
            variants[name] = value
        value = deepcopy(report)
        next(r for r in value["relations"] if r["kind"]=="imports")["alias_spans"] = [[0,4]]
        variants["alias outside statement"] = value
        for name,value in variants.items():
            with self.subTest(name=name), self.assertRaises(ValueError):
                validate(value)

    def test_eof_only_between_frames(self):
        self.assertIsNone(wire.receive(io.BytesIO(), 10, eof=True))
        for raw in (b"\0", b"\0\0\0\x02x", b"\0\0\0\x0b"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                wire.receive(io.BytesIO(raw), 10, eof=True)

    def test_metadata_types_and_duplicates(self):
        for raw in (b'{"id":true,"version":1}', b'{"id":1,"id":2,"version":1}', b'{"id":1,"version":true}'):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                wire.header(raw)

    def test_selection_is_explicit(self):
        with AgentSession() as session:
            self.assertEqual(session.run({"op":"session_status"})["backend"], "one-shot")
        with self.assertRaises(ValueError):
            AgentSession(backend="rust")


@unittest.skipUnless(os.name=="nt", "Windows worker Job required")
class ResidentTests(unittest.TestCase):
    def test_reuse_compiler_and_native_snapshots(self):
        resident = Resident()
        try:
            for raw in (b"def f(): return 1+2\n", b"return 1\n", b"def unfinished(\n"):
                reference = ast_v2.analyze_captured(raw, "x.py", ast_v2.digest(raw), structural=True)
                report = resident.analyze(raw, "x.py", ast_v2.digest(raw), ast_v2._budgets(None), lambda: None)
                self.assertEqual(report["snapshot_id"], reference["snapshot_id"])
                self.assertEqual(report["PYTHON_SYNTAX"], reference["PYTHON_SYNTAX"])
            self.assertEqual(resident.status()["starts"],1)
        finally:
            resident.close()
        self.assertEqual(resident.status()["exits"],1)

    def test_cancelled_before_start(self):
        resident = Resident()
        def cancelled():
            raise WorkerFailure("CANCELLED")
        with self.assertRaisesRegex(WorkerFailure, "CANCELLED"):
            resident.analyze(b"", "x.py", ast_v2.digest(b""), ast_v2._budgets(None), cancelled)
        self.assertEqual(resident.status()["starts"],0)
