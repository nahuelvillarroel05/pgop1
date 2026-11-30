import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"cli"))
from pgopcore.agent_session import AgentSession

@unittest.skipUnless(sys.platform=="linux" and os.uname().machine=="x86_64","Linux x86-64")
class SourceControls(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory(dir=os.getenv("PGOP_TEST_TMP"))
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.data=b"def original():\n    return 41\n"
        for p in ("sample.py","sibling.py"):
            (self.root/p).write_bytes(self.data)
        self.session=self.enterContext(AgentSession(self.root,sources=["sample.py","sibling.py"]))

    def query(self,path="sample.py",session=None,**options):
        return (session or self.session).run({"op":"verify_claims","claims":[{"id":"q","path":path,
            "claim":{"kind":"symbol","qualified":path[:-3]+".original","node":"FunctionDef"}}]},**options)

    def receipt(self,row,session=None):
        return (session or self.session).run({"op":"get_evidence","receipt_id":row["receipt_id"]})

    def test_distinct_captures_same_bytes(self):
        a=self.query()["sources"]["sample.py"];b=self.query("sibling.py")["sources"]["sibling.py"]
        self.assertEqual(a["sha256"],b["sha256"]);self.assertNotEqual(a["capture_id"],b["capture_id"])

    def test_session_scope(self):
        r=self.query()
        with AgentSession(self.root,sources=["sample.py"]) as other:
            self.assertEqual(self.receipt(r,other)["error"],"RECEIPT_UNAVAILABLE")

    def test_new_receipt_recovers(self):
        r=self.receipt(self.query())
        self.assertEqual(r["retrieval"],"HISTORICAL_EVIDENCE")
        self.assertEqual(r["results"][0]["verdict"],"SUPPORTED")
        self.assertEqual(r["captures"]["sample.py"]["platform_profile"],"linux-x86_64-ext4-openat2-v1")

    def test_ordinary_edit_before_refresh(self):
        first=self.query();(self.root/"sample.py").write_bytes(self.data+b"# revised\n")
        self.assertEqual(self.receipt(first)["error"],"RECEIPT_UNAVAILABLE")
        self.assertEqual(self.query()["results"][0]["verdict"],"INSUFFICIENT_EVIDENCE")

    def test_refresh_current_capture(self):
        a=self.query();(self.root/"sample.py").write_bytes(self.data+b"# new\n")
        self.session.refresh_source("sample.py");b=self.query()
        self.assertEqual(b["results"][0]["verdict"],"SUPPORTED")
        self.assertNotEqual(a["sources"]["sample.py"],b["sources"]["sample.py"])

    def test_historical_receipt_after_refresh(self):
        a=self.query();(self.root/"sample.py").write_bytes(self.data+b"# new\n")
        self.session.refresh_source("sample.py");b=self.receipt(a)
        self.assertEqual(b["retrieval"],"HISTORICAL_EVIDENCE")
        self.assertEqual(a["sources"]["sample.py"]["sha256"],b["captures"]["sample.py"]["sha256"])

    def test_verification_cooperative_pre_cancel(self):
        cancel=threading.Event();cancel.set()
        before=self.session.run({"op":"session_status"})["receipt_bytes"]
        self.assertEqual(self.query(cancelled=cancel)["error"],"CANCELLED")
        self.assertEqual(self.session.run({"op":"session_status"})["receipt_bytes"],before)

    def test_acquisition_preview_cooperative_pre_cancel(self):
        from unittest.mock import patch
        cancel=threading.Event()
        self.assertEqual(self.session.preview_source("sample.py",cancelled=cancel)["captured_valid_bytes"],len(self.data))
        cancel.set()
        with patch.object(self.session.engine,"read_source",side_effect=AssertionError("unexpected read")):
            result=self.session.preview_source("sample.py",cancelled=cancel)
        self.assertEqual(result,{"reasons":["DISCOVERY_CANCELED"],"captured_valid_bytes":0})

    def test_preview_overlapping_owner_revocation(self):
        from unittest.mock import patch
        entered=threading.Event()
        original=self.session.engine.read_source
        results=[]
        def hold(registry,row):
            raw=original(registry,row)
            entered.set()
            if not self.session._revoking.wait(2):
                raise RuntimeError("revocation did not start")
            return raw
        def preview():
            results.append(self.session.preview_source("sample.py"))
        with patch.object(self.session.engine,"read_source",side_effect=hold):
            thread=threading.Thread(target=preview)
            thread.start()
            try:
                self.assertTrue(entered.wait(2))
                self.session.revoke_source("sample.py")
            finally:
                thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results,[{"reasons":["DISCOVERY_CANCELED"],"captured_valid_bytes":0}])

    def test_local_withdrawal(self):
        a=self.query();self.session.revoke_source("sample.py")
        self.assertEqual(self.receipt(a)["error"],"RECEIPT_UNAVAILABLE")
        self.assertEqual(self.query()["results"][0]["verdict"],"INSUFFICIENT_EVIDENCE")
        self.session.authorize_source("sample.py")
        self.assertEqual(self.receipt(a)["error"],"RECEIPT_UNAVAILABLE")

    def test_closed_session(self):
        self.session.run({"op":"close_session"})
        self.assertEqual(self.query()["error"],"SESSION_CLOSED")

    def test_root_replaced(self):
        root=self.root/"project";root.mkdir();(root/"sample.py").write_bytes(self.data)
        with AgentSession(root,sources=["sample.py"]) as session:
            r=self.query(session=session)
            root.rename(self.root/"old")
            root.mkdir();(root/"sample.py").write_bytes(self.data)
            self.assertEqual(self.receipt(r,session)["error"],"RECEIPT_UNAVAILABLE")

    def test_grant_policy(self):
        for name in (".ssh/id.py","../other.py","a.txt"):
            with self.assertRaises((ValueError,OSError)):
                self.session.authorize_source(name)
        (self.root/"hidden.py").write_bytes(b'api_key = "fixture"\n')
        with self.assertRaises(ValueError):
            self.session.authorize_source("hidden.py")
        self.assertEqual(self.query("hidden.py")["results"][0]["verdict"],"INSUFFICIENT_EVIDENCE")
