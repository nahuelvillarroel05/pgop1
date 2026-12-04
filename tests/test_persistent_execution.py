import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from zipfile import BadZipFile, ZIP_DEFLATED, ZipFile

from pgopcore.execution_evidence import Reason, Verdict, digest
from pgopcore.persistent_execution import CustodyError, PersistentExecutionAuthority
from pgopcore.streaming_artifact import StreamingArtifact, verify_zip
from pgopcore.tree_execution import TreeExecutionAuthority


class Workspace(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        self.root = directory / "fixture"
        self.store = directory / "custody"
        self.witness = directory / "witness"
        for path in (self.root, self.store, self.witness):
            path.mkdir(mode=0o700)
        self.recipe(b"from pathlib import Path\nPath('result.txt').write_text('observed')\n")

    def recipe(self, raw):
        (self.root / "recipe.py").write_bytes(raw)
        self.sha = digest(raw)

    def authority(self, cls=PersistentExecutionAuthority, **kwargs):
        return cls(self.root, self.store, self.witness, **kwargs)

    def grant(self, auth, **kwargs):
        return auth.authorize("task", "recipe.py", self.sha, ("result.txt",), **kwargs)

    def grant_for_crash(self):
        with self.authority(initialize=True) as auth:
            return self.grant(auth)

    def fork_exit(self, action):
        child = os.fork()
        if child == 0:
            try:
                action()
            except BaseException:
                os._exit(99)
            os._exit(97)
        _, status = os.waitpid(child, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 42)

    def test_normal_restart_retains_validity_revocation_and_exactly_once(self):
        with self.authority(initialize=True) as auth:
            grant = self.grant(auth)
            body = auth.observe(grant)
        with self.authority() as auth:
            row = auth.history(grant.run)
            self.assertEqual(row["receipt"], body)
            query = dict(kind="file_generated", subject="result.txt", expected=True)
            self.assertEqual(auth.verify(grant, body, query).verdict, Verdict.SUPPORTED)
            self.assertEqual(auth.verify(grant, body + b" ", query).reason, Reason.INVALID_WITNESS)
            (self.root / "result.txt").write_text("changed")
            self.assertEqual(auth.verify(grant, body, query).reason, Reason.STALE_EVIDENCE)
            with self.assertRaises(PermissionError):
                auth.observe(grant)
            auth.revoke(grant.run)
        with self.authority() as auth:
            self.assertEqual(auth.verify(grant, body, query).reason, Reason.AUTHORIZATION_REVOKED)
            self.assertEqual(auth.history(grant.run)["state"], "SEALED")

    def test_capacity_is_reserved_for_terminal_event(self):
        with patch("pgopcore.persistent_execution.MAX_EVENTS", 5):
            with self.authority(initialize=True) as auth:
                grant = self.grant(auth)
                other = self.grant(auth)
                original = auth._launch
                def cannot_steal_terminal_slot(*args):
                    with self.assertRaisesRegex(CustodyError, "custody limit"):
                        auth.revoke(other.run)
                    return original(*args)
                with patch.object(auth, "_launch", cannot_steal_terminal_slot):
                    auth.observe(grant)
            with self.authority() as auth:
                self.assertEqual(auth.history(grant.run)["state"], "SEALED")

    def test_two_supervisors_cannot_interleave(self):
        with self.authority(initialize=True):
            with self.assertRaises(BlockingIOError):
                self.authority()

    def test_consumed_run_is_indeterminate_after_crash_before_launch(self):
        grant = self.grant_for_crash()

        def stop():
            class Interrupted(PersistentExecutionAuthority):
                def _launch(self, *_):
                    os._exit(42)

            with self.authority(Interrupted) as auth:
                auth.observe(grant)

        self.fork_exit(stop)
        with self.authority() as auth:
            self.assertEqual(auth.history(grant.run)["state"], "INDETERMINATE")
            self.assertFalse((self.root / "result.txt").exists())
            with self.assertRaises(PermissionError):
                auth.observe(grant)

    def test_rollback_journal_discards_incomplete_transaction(self):
        grant = self.grant_for_crash()

        def stop():
            with self.authority() as auth:
                auth._db.execute("BEGIN IMMEDIATE")
                auth._db.execute("INSERT INTO events VALUES (?, ?, ?)", (3, "bad", b"x"))
                os._exit(42)

        self.fork_exit(stop)
        with self.authority() as auth:
            self.assertEqual(auth.history(grant.run)["state"], "AUTHORIZED")
            self.assertEqual(auth._seq, 2)

    def test_publication_window_recovers_without_redispatch(self):
        grant = self.grant_for_crash()

        def stop():
            class Interrupted(PersistentExecutionAuthority):
                def _write_anchor(self):
                    if self._seq == 3:
                        os._exit(42)
                    super()._write_anchor()

            with self.authority(Interrupted) as auth:
                auth.observe(grant)

        self.fork_exit(stop)
        with self.authority() as auth:
            self.assertEqual(auth.history(grant.run)["state"], "INDETERMINATE")
            with self.assertRaises(PermissionError):
                auth.observe(grant)

    def test_restore_old_database_rejected_and_original_recoverable(self):
        grant = self.grant_for_crash()
        path = self.store / "events.sqlite"
        stale = path.with_name("stale")
        current = path.with_name("current")
        shutil.copy2(path, stale)
        with self.authority() as auth:
            auth.observe(grant)
        path.replace(current)
        stale.replace(path)
        with self.assertRaisesRegex(CustodyError, "older"):
            self.authority()
        current.replace(path)
        with self.authority() as auth:
            self.assertEqual(auth.history(grant.run)["state"], "SEALED")

    def test_replaced_chain_body_rejected(self):
        grant = self.grant_for_crash()
        with sqlite3.connect(self.store / "events.sqlite") as db:
            db.execute("UPDATE events SET body=? WHERE seq=2", (b"{}",))
        with self.assertRaisesRegex(CustodyError, "chain"):
            self.authority()

    def test_reopen_preserves_expiration(self):
        with self.authority(initialize=True) as auth:
            grant = self.grant(auth, ttl=1)
        delay = max(0, grant.expires_ns - time.monotonic_ns()) / 10**9
        time.sleep(delay + 0.01)
        with self.authority() as auth:
            self.assertEqual(auth.history(grant.run)["current_status"], Reason.STALE_EVIDENCE)

    def test_live_cgroup_waits_for_detached_descendant(self):
        self.recipe(b"""import os, time
if os.fork() == 0:
    os.setsid()
    time.sleep(.25)
    with open('result.txt','w') as f:
        f.write('after leader')
    print('PGOP_OK', flush=True)
else:
    print('private fixture content', flush=True)
""")
        with self.authority(TreeExecutionAuthority, initialize=True, allowed_lines=(b"PGOP_OK",)) as auth:
            grant = self.grant(auth)
            receipt = auth.observe(grant)
            row, = json.loads(receipt)["processes"]
            self.assertTrue(row["after_main"])
            self.assertTrue(row["group_empty"])
            self.assertEqual(row["logs"]["stdout"]["exported_lines"], ["PGOP_OK"])
            self.assertTrue(row["logs"]["stdout"]["withheld"])
            self.assertNotIn(b"private fixture content", receipt)
            query = dict(kind="tree_terminated", subject=None, expected=True)
            self.assertEqual(auth.verify(grant, receipt, query).verdict, Verdict.SUPPORTED)
            self.assertEqual((self.root / "result.txt").read_text(), "after leader")

    def test_live_cgroup_cancels_detached_descendant(self):
        self.recipe(b"""import os, time
if os.fork() == 0:
    os.setsid()
    print('x'*65536, flush=True)
    time.sleep(7)
    open('result.txt','w').close()
""")
        event = threading.Event()
        with self.authority(TreeExecutionAuthority, initialize=True) as auth:
            grant = self.grant(auth)
            timer = threading.Timer(.35, event.set)
            timer.start()
            try:
                receipt = auth.observe(grant, cancel=event)
            finally:
                timer.join()
            row, = json.loads(receipt)["processes"]
            self.assertEqual(row["state"], "cancelled")
            self.assertTrue(row["group_empty"])
            self.assertTrue(row["group_killed"])
            self.assertGreater(row["logs"]["stdout"]["bytes_read"], 384)
            self.assertTrue(row["logs"]["stdout"]["truncated"])
            self.assertFalse((self.root / "result.txt").exists())

    def test_streaming_hash_and_replacement_mid_acquisition(self):
        fixture = self.root / "large"
        original = b"x" * (2**20 + 33)
        fixture.write_bytes(original)
        with StreamingArtifact(self.root, "large", budget=len(original)) as capture:
            self.assertEqual(capture.acquire()["sha256"], digest(original))
        with StreamingArtifact(self.root, "large", budget=len(original)) as capture:
            self.assertIsNone(capture.advance())
            fixture.rename(fixture.with_name("prior"))
            fixture.write_bytes(original)
            with self.assertRaisesRegex(ValueError, "identity"):
                capture.advance()

    def test_streaming_zip_checks_crc_manifest_and_budget(self):
        fixture = self.root / "archive.zip"
        raw = b"alpha\x00" * (2**18)
        with ZipFile(fixture, "w", compression=ZIP_DEFLATED) as archive:
            archive.writestr("a.txt", raw)
            archive.writestr("MANIFEST.json", json.dumps({"a.txt": digest(raw)}))
        size = fixture.stat().st_size
        result = verify_zip(self.root, "archive.zip", budget=size, expanded_budget=2**21,
                            require_manifest=True)
        self.assertEqual(result["crc"], "PASS")
        self.assertTrue(result["manifest_verified"])
        with self.assertRaisesRegex(BadZipFile, "budget"):
            verify_zip(self.root, "archive.zip", budget=size, expanded_budget=2**19)
        with fixture.open("r+b") as handle:
            handle.seek(36)
            item = handle.read(1)[0]
            handle.seek(36)
            handle.write(bytes([item ^ 1]))
        with self.assertRaises((BadZipFile, ValueError)):
            verify_zip(self.root, "archive.zip", budget=size, expanded_budget=2**21)

    def test_streaming_zip_rejects_ambiguous_and_false_manifest(self):
        fixture = self.root / "archive.zip"
        for names in (("A/item", "a/other"), ("plain", "MANIFEST.json")):
            with ZipFile(fixture, "w") as archive:
                for name in names:
                    archive.writestr(name, b"null")
            with self.assertRaises(BadZipFile):
                verify_zip(self.root, "archive.zip", budget=2**20, expanded_budget=2**20)
