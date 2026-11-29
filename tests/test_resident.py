import io
import os
import unittest

from pgopcore.agent_session import AgentSession
from pgopcore.resident import Resident, WorkerFailure
from pgopcore.runtime.candidate import resident_protocol as wire, static_ast_v2 as ast_v2


class ProtocolTests(unittest.TestCase):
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
