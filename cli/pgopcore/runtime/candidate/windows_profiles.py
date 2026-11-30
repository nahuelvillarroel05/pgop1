"""Native NT version and explicit build qualification for handle-relative reads."""
import ctypes
import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Profile:
    name: str
    qualified: bool


PROFILES = {
    (10, 0, 19045, 1): Profile("windows-10-19045-client-ntfs-x64", True),
    (10, 0, 26100, 3): Profile("windows-server-2025-26100-ntfs-x64", False),
}
KERNEL_APIS = frozenset(("CreateFileW", "CloseHandle", "GetFileType", "GetFileInformationByHandleEx",
                         "GetVolumeInformationByHandleW", "GetFinalPathNameByHandleW", "GetDriveTypeW",
                         "GetCurrentProcess", "IsWow64Process2"))
NT_APIS = frozenset(("RtlGetVersion", "NtCreateFile", "RtlNtStatusToDosError"))


def native_version(ntdll):
    if os.name != "nt":
        raise ValueError("UNSUPPORTED_SAFE_READ_PLATFORM")

    class Version(ctypes.Structure):
        _fields_ = [(k, ctypes.c_uint32) for k in ("size", "major", "minor", "build", "platform")] + [
            ("service_pack", ctypes.c_wchar * 128), ("sp_major", ctypes.c_uint16),
            ("sp_minor", ctypes.c_uint16), ("suite_mask", ctypes.c_uint16),
            ("product_type", ctypes.c_ubyte), ("reserved", ctypes.c_ubyte)]

    info = Version()
    info.size = ctypes.sizeof(info)
    fn = ntdll.RtlGetVersion
    fn.argtypes, fn.restype = [ctypes.POINTER(Version)], ctypes.c_int32
    if info.size != 284 or fn(ctypes.byref(info)) != 0:
        raise ValueError("UNAVAILABLE_WINDOWS_VERSION")
    return info.major, info.minor, info.build, info.product_type


def identify(version, kernel, ntdll):
    profile = PROFILES.get(version)
    if profile is None:
        raise ValueError("UNSUPPORTED_WINDOWS_BUILD")
    if not all(callable(getattr(lib, name, None)) for lib, names in
               ((kernel, KERNEL_APIS), (ntdll, NT_APIS)) for name in names):
        raise ValueError("UNSUPPORTED_WINDOWS_CAPABILITY")
    return profile


def require_qualified(profile):
    if not profile.qualified:
        raise ValueError("UNQUALIFIED_WINDOWS_PROFILE")
