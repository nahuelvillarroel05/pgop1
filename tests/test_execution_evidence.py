from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
import time
import unittest
from unittest.mock import patch

from pgopcore.alternative_witness import Witness, counterproof
from pgopcore.audit_policy import Decision, Reason, Verdict, WitnessStatus, audit
from pgopcore.execution_evidence import ExecutionAuthority, digest


class AuditPolicyTests(unittest.TestCase):
    def test_separate_audit_and_verdict(self):
        u, y, n = Verdict.INSUFFICIENT, Verdict.SUPPORTED, Verdict.CONTRADICTED
        for label in (y, n):
            row = audit(label, u, reason=Reason.AMBIGUOUS_DECLARATION)
            self.assertEqual((row.verdict, row.decision, row.assertion_alert),
                             (u, Decision.UNSUPPORTED_ASSERTION, True))
        self.assertEqual(audit(y, n).decision, Decision.REJECTED_CONTRADICTION)
        self.assertEqual(audit(u, n).decision, Decision.AGENT_ABSTAINED_DEFINITIVE_AVAILABLE)
        self.assertEqual(audit(n, n).decision, Decision.INCOMPLETE_EVIDENCE)
        self.assertEqual(audit(n, n, witness=WitnessStatus.VALIDATED).decision, Decision.VERIFIED)
        self.assertEqual(audit(n, n, witness_required=False).decision, Decision.VERIFIED)
        self.assertFalse(audit(y, y, witness=WitnessStatus.INVALID).assertion_alert)
        self.assertEqual(audit(y, y, witness=WitnessStatus.REVOKED).decision, Decision.STALE_EVIDENCE)
        self.assertEqual(audit(y, u, reason=Reason.AUTHORIZATION_REVOKED, eligible=False).decision,
                         Decision.STALE_EVIDENCE)


class AlternativeWitnessTests(unittest.TestCase):
    def setUp(self):
        self.raw = b"def f(x):\n    if x > 0:\n        return 3\n        return 4\n    return 0\n"
        self.claim = dict(kind="implementation", scope="sample.f", form="return", expr="2",
                          branch=dict(test="x > 0", arm="body"))
        self.witness = Witness("sample.py", 3, 4, "counterexample", "s")

    def proof(self, w, raw=None, coverage=None):
        src = self.raw if raw is None else raw
        return counterproof(path="sample.py", source=src, source_sha256=digest(src),
                            claim=self.claim, session="s", witnesses=[w],
                            coverage={"sample.py"} if coverage is None else coverage)

    def test_positive_and_negative_witnesses(self):
        self.assertTrue(self.proof(self.witness))
        for changes in (dict(last=9), dict(role="declaration"), dict(session="old"),
                        dict(last=3), dict(path="missing.py"), dict(first=2, last=2)):
            with self.subTest(changes=changes):
                self.assertFalse(self.proof(replace(self.witness, **changes)))
        self.assertFalse(self.proof(self.witness, coverage=set()))
        self.assertFalse(self.proof(self.witness, self.raw + b"def f(x):\n    return 2\n"))
        for scope in (None, [], 42):
            with self.subTest(scope=scope):
                self.claim["scope"] = scope
                self.assertFalse(self.proof(self.witness))


class ExecutionTests(unittest.TestCase):
    def setUp(self):
        from os import environ
        tmp = TemporaryDirectory(dir=environ.get("PGOP_TEST_TMP"))
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = b"from pathlib import Path\nPath('out.txt').write_bytes(b'payload')\n"
        self.recipe = self.root / "recipe.py"
        self.recipe.write_bytes(self.source)
        self.owner = ExecutionAuthority(self.root)
        self.owner.__enter__()
        self.addCleanup(self.owner.__exit__)

    def grant(self):
        return self.owner.authorize("unit", "recipe.py", digest(self.source), ("out.txt",))

    def file_claim(self, grant, receipt):
        return self.owner.verify(grant, receipt, dict(kind="file_generated", subject="out.txt", expected=True))

    def test_authentic_and_tampered_observations(self):
        grant = self.grant()
        receipt = self.owner.observe(grant)
        self.assertEqual(self.file_claim(grant, receipt).verdict, Verdict.SUPPORTED)
        with self.assertRaises(PermissionError):
            self.owner.observe(grant)
        self.assertEqual(self.file_claim(grant, receipt + b" ").reason, Reason.INVALID_WITNESS)
        self.assertEqual(self.file_claim(self.grant(), receipt).reason, Reason.INVALID_WITNESS)
        other = self.root / "same.txt"
        other.write_bytes(b"payload")
        other.replace(self.root / "out.txt")
        self.assertEqual(self.file_claim(grant, receipt).reason, Reason.STALE_EVIDENCE)
        self.owner.revoke(grant.run)
        self.assertEqual(self.file_claim(grant, receipt).reason, Reason.AUTHORIZATION_REVOKED)

    def test_revocation_during_observation_denies_receipt(self):
        self.source = b"import time\nfrom pathlib import Path\nPath('ready').touch()\ntime.sleep(2)\n"
        self.recipe.write_bytes(self.source)
        grant = self.grant()
        revoked = Event()

        def revoke():
            end = time.monotonic() + 1.5
            while not (self.root / "ready").exists() and time.monotonic() < end:
                time.sleep(.01)
            if (self.root / "ready").exists():
                self.owner.revoke(grant.run)
                revoked.set()

        thread = Thread(target=revoke)
        thread.start()
        try:
            with self.assertRaises(PermissionError):
                self.owner.observe(grant)
        finally:
            thread.join()
        self.assertTrue(revoked.is_set())
        self.assertNotIn(grant.run, self.owner.anchors)

    def test_task_checks_every_requirement(self):
        grant = self.grant()
        receipt = self.owner.observe(grant)
        verdict, rows = self.owner.task_completion(grant, receipt, {
            "file": dict(kind="file_generated", subject="out.txt", expected=True),
            "tests": dict(kind="tests_passed", subject=None, expected=65),
            "exit": dict(kind="exit_code", subject=None, expected=6),
        })
        self.assertEqual(verdict, Verdict.CONTRADICTED)
        self.assertEqual({k: a.verdict for k, a in rows.items()}, {
            "file": Verdict.SUPPORTED, "tests": Verdict.INSUFFICIENT, "exit": Verdict.CONTRADICTED})

    def test_malformed_artifact_claim_is_insufficient_with_or_without_file(self):
        grant = self.grant()
        receipt = self.owner.observe(grant, max_tests=0)
        bad_kinds = (("artifact_sha256", "broken"), ("zip_members", [3]), ("zip_manifest", {"x": "broken"}))
        for observed_receipt in (receipt, self.owner.observe(new_grant := self.grant())):
            target = grant if observed_receipt == receipt else new_grant
            for kind, expected in bad_kinds:
                with self.subTest(kind=kind, exists=target == new_grant):
                    result = self.owner.verify(target, observed_receipt, dict(kind=kind, subject="out.txt", expected=expected))
                    self.assertEqual((result.verdict, result.reason), (Verdict.INSUFFICIENT, Reason.OUT_OF_SCOPE))

    def test_expiry_during_seal_makes_no_anchor(self):
        grant = self.grant()
        snapshot = self.owner.snapshot
        now = time.monotonic_ns()
        calls = 0

        def take(name):
            nonlocal calls, now
            value = snapshot(name)
            calls += 1
            if calls == 3:
                now = grant.expires_ns
            return value

        # No child is needed to exercise expiration between final capture and seal.
        with patch("pgopcore.execution_evidence.time.monotonic_ns", side_effect=lambda: now):
            with patch.object(self.owner, "snapshot", side_effect=take):
                with self.assertRaises(PermissionError):
                    self.owner.observe(grant, max_tests=0)
        self.assertEqual(calls, 3)
        self.assertNotIn(grant.run, self.owner.anchors)

    def test_expiry_mid_conjunction_invalidates_definitive_rows(self):
        grant = self.grant()
        receipt = self.owner.observe(grant)
        confirm = self.owner.verify
        now = time.monotonic_ns()
        calls = 0

        def check(*args):
            nonlocal calls, now
            value = confirm(*args)
            calls += 1
            if calls == 3:
                self.assertEqual(value.verdict, Verdict.CONTRADICTED)
                now = grant.expires_ns
            return value

        with patch("pgopcore.execution_evidence.time.monotonic_ns", side_effect=lambda: now):
            with patch.object(self.owner, "verify", side_effect=check):
                verdict, rows = self.owner.task_completion(grant, receipt, {
                    "exit":dict(kind="exit_code",subject=None,expected=7),
                    "file":dict(kind="file_generated",subject="out.txt",expected=True),
                })
        self.assertEqual(verdict, Verdict.INSUFFICIENT)
        self.assertTrue(all(v.reason is Reason.STALE_EVIDENCE for v in rows.values()))

    def test_cancel_during_input_preparation_prevents_dispatch(self):
        import json
        from tempfile import TemporaryFile
        grant = self.grant()
        cancel = Event()

        def arrange():
            cancel.set()
            return TemporaryFile()

        with patch("pgopcore.execution_evidence.TemporaryFile", side_effect=arrange):
            receipt = self.owner.observe(grant, cancel=cancel)
        event, = json.loads(receipt)["processes"]
        self.assertEqual(event["state"], "not_started_cancelled")
        self.assertNotIn("pid", event)
        self.assertFalse((self.root / "out.txt").exists())
