import errno
import os
from pathlib import Path
import platform
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from linux_identity_probe import inspect_identity


@unittest.skipUnless(sys.platform == "linux" and platform.machine() == "x86_64", "Linux x86-64 probe")
class LinuxIdentityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.root_fd = os.open(tmp.name, os.O_PATH | os.O_DIRECTORY)
        self.addCleanup(os.close, self.root_fd)

    def test_regular_file_matches_filesystem_identity(self):
        file = self.root / "source"
        file.write_bytes(b"fixture\n")
        actual = inspect_identity(self.root_fd, "source")
        expected = file.stat()
        self.assertEqual(
            (actual["device"], actual["inode"], actual["size"]),
            (expected.st_dev, expected.st_ino, expected.st_size),
        )

    def test_directory_is_outside_regular_file_profile(self):
        (self.root / "subdir").mkdir()
        with self.assertRaises(ValueError):
            inspect_identity(self.root_fd, "subdir")

    def test_symbolic_link_is_refused_by_the_kernel(self):
        (self.root / "regular").touch()
        (self.root / "link").symlink_to("regular")
        with self.assertRaises(OSError) as caught:
            inspect_identity(self.root_fd, "link")
        self.assertEqual(caught.exception.errno, errno.ELOOP)

    def test_multiple_hard_links_are_outside_profile(self):
        first = self.root / "first"
        first.touch()
        os.link(first, self.root / "second")
        with self.assertRaises(ValueError):
            inspect_identity(self.root_fd, "first")
