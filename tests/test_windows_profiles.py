import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "cli"))
from pgopcore.runtime.candidate import windows_profiles as profiles


class Profiles(unittest.TestCase):
    def setUp(self):
        self.kernel = SimpleNamespace(**dict.fromkeys(profiles.KERNEL_APIS, len))
        self.nt = SimpleNamespace(**dict.fromkeys(profiles.NT_APIS, len))

    def profile(self, ver):
        return profiles.identify(ver, self.kernel, self.nt)

    def test_unknown(self):
        for v in [(10,0,26100,1),(10,0,19045,3),(10,0,99999,3),(10,0,26100,2)]:
            with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WINDOWS_BUILD"):
                self.profile(v)

    def test_missing_capabilities(self):
        for lib, name in [(self.kernel,"GetFileInformationByHandleEx"),(self.nt,"NtCreateFile")]:
            original = getattr(lib,name)
            delattr(lib,name)
            with self.assertRaisesRegex(ValueError, "UNSUPPORTED_WINDOWS_CAPABILITY"):
                self.profile((10,0,19045,1))
            setattr(lib,name,original)

    def test_unqualified_server(self):
        profile = self.profile((10,0,26100,3))
        self.assertIn("server", profile.name)
        with self.assertRaisesRegex(ValueError, "UNQUALIFIED_WINDOWS_PROFILE"):
            profiles.require_qualified(profile)

    def test_historical_profile(self):
        profiles.require_qualified(self.profile((10,0,19045,1)))
