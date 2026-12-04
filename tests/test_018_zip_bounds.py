"""Regression checks for the bounded central directory preflight."""
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from pgopcore.streaming_artifact import verify_zip


class ZipBoundsTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.path = self.root / "two.zip"
        with ZipFile(self.path, "w") as archive:
            archive.writestr("one.txt", b"one")
            archive.writestr("two.txt", b"two")

    def verify(self):
        return verify_zip(self.root, self.path.name, budget=1024, expanded_budget=32)

    def reject_before_materializing(self):
        with patch("pgopcore.streaming_artifact.ZipFile") as parser:
            with self.assertRaises(BadZipFile):
                self.verify()
            parser.assert_not_called()

    def test_effective_directory_underdeclared(self):
        raw = bytearray(self.path.read_bytes())
        struct.pack_into("<HH", raw, len(raw) - 14, 1, 1)
        self.path.write_bytes(raw)
        self.reject_before_materializing()

    def test_effective_directory_overdeclared(self):
        raw = bytearray(self.path.read_bytes())
        struct.pack_into("<HH", raw, len(raw) - 14, 3, 3)
        self.path.write_bytes(raw)
        self.reject_before_materializing()

    def test_truncated_entry(self):
        raw = bytearray(self.path.read_bytes())
        first_central = struct.unpack_from("<I", raw, len(raw) - 6)[0]
        struct.pack_into("<H", raw, first_central + 28, 512)
        self.path.write_bytes(raw)
        self.reject_before_materializing()

    def test_zip64_entry_outside_profile(self):
        raw = bytearray(self.path.read_bytes())
        first_central = struct.unpack_from("<I", raw, len(raw) - 6)[0]
        struct.pack_into("<I", raw, first_central + 24, 0xFFFFFFFF)
        self.path.write_bytes(raw)
        self.reject_before_materializing()

    def test_bounded_archive_still_passes(self):
        self.assertEqual(set(self.verify()["members"]), {"one.txt", "two.txt"})
