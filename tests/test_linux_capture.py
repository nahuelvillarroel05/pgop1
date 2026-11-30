import hashlib
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from linux_capture import LinuxCaptureSession


@unittest.skipUnless(sys.platform == "linux" and os.uname().machine == "x86_64", "Linux x86-64")
class CaptureTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.fd = os.open(folder.name, os.O_DIRECTORY)
        self.addCleanup(os.close, self.fd)
        self.session = LinuxCaptureSession(self.fd, limit=32)
        self.addCleanup(self.session.close)
        self.path = self.root / "source.py"
        self.path.write_bytes(b'# fixture\r\nx=1\n')
        self.grant = self.session.grant("source.py")

    def test_bytes_and_receipt(self):
        raw, receipt = self.session.capture(self.grant)
        self.assertEqual(raw, self.path.read_bytes())
        self.assertEqual(receipt.sha256, hashlib.sha256(raw).hexdigest())
        self.assertEqual(receipt.inode, self.path.stat().st_ino)
        self.assertEqual(receipt, self.session.revalidate(receipt))

    def test_replacement_with_identical_bytes(self):
        self.path.rename(self.root / "previous.py")
        self.path.write_bytes((self.root / "previous.py").read_bytes())
        with self.assertRaises(ValueError):
            self.session.capture(self.grant)

    def test_other_session_cannot_consume_grant_or_receipt(self):
        other = LinuxCaptureSession(self.fd)
        self.addCleanup(other.close)
        _, receipt = self.session.capture(self.grant)
        with self.assertRaises(PermissionError):
            other.capture(self.grant)
        with self.assertRaises(PermissionError):
            other.revalidate(receipt)

    def test_exact_limit_and_empty_content(self):
        for size in (0, 32, 33):
            self.path.write_bytes(b'x' * size)
            grant = self.session.grant("source.py")
            if size == 33:
                with self.assertRaises(ValueError):
                    self.session.capture(grant)
            else:
                self.assertEqual(len(self.session.capture(grant)[0]), size)

    def test_inflight_revocation_blocks_publication(self):
        digest = hashlib.sha256
        def revoke_at_hash(data):
            self.session.revoke(self.grant)
            return digest(data)
        with mock.patch("pgopcore.runtime.candidate.linux_capture.hashlib.sha256", side_effect=revoke_at_hash):
            with self.assertRaises(PermissionError):
                self.session.capture(self.grant)

    def test_inflight_modification_blocks_publication(self):
        digest = hashlib.sha256
        def modify_at_hash(data):
            self.path.write_bytes(b'new')
            return digest(data)
        with mock.patch("pgopcore.runtime.candidate.linux_capture.hashlib.sha256", side_effect=modify_at_hash):
            with self.assertRaises(ValueError):
                self.session.capture(self.grant)

    def test_revocation_and_regrant(self):
        _, old = self.session.capture(self.grant)
        self.session.revoke(self.grant)
        fresh = self.session.grant("source.py")
        with self.assertRaises(PermissionError):
            self.session.revalidate(old)
        self.assertNotEqual(fresh, self.grant)
        self.assertEqual(self.session.capture(fresh)[1].grant, fresh)

    def test_closed_session(self):
        self.session.close()
        self.session.close()
        with self.assertRaises(PermissionError):
            self.session.capture(self.grant)
        with self.assertRaises(ValueError):
            self.session.grant("source.py")

    def test_receipt_requires_bound_digest(self):
        _, receipt = self.session.capture(self.grant)
        with self.assertRaises(ValueError):
            self.session.revalidate(replace(receipt, sha256="0" * 64))

    def test_root_descriptor_survives_directory_rename(self):
        nested = self.root / "old"
        nested.mkdir()
        (nested / "x").write_bytes(b"bound")
        fd = os.open(nested, os.O_DIRECTORY)
        try:
            nested_session = LinuxCaptureSession(fd)
        finally:
            os.close(fd)
        self.addCleanup(nested_session.close)
        grant = nested_session.grant("x")
        nested.rename(self.root / "moved")
        nested.mkdir()
        (nested / "x").write_bytes(b"new")
        self.assertEqual(nested_session.capture(grant)[0], b"bound")
