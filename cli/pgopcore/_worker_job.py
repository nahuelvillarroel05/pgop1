"""Windows resource limits for the local AST service (no filesystem sandbox)."""
import ctypes as ct
from ctypes import wintypes as wt
from contextlib import contextmanager

kernel = ct.WinDLL("kernel32", use_last_error=True)


def api(name, result, *arguments):
    function = getattr(kernel, name)
    function.restype = result
    function.argtypes = arguments
    return function


create_job = api("CreateJobObjectW", wt.HANDLE, ct.c_void_p, wt.LPCWSTR)
set_job = api("SetInformationJobObject", wt.BOOL, wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD)
query_job = api("QueryInformationJobObject", wt.BOOL, wt.HANDLE, ct.c_int, ct.c_void_p, wt.DWORD, ct.c_void_p)
assign = api("AssignProcessToJobObject", wt.BOOL, wt.HANDLE, wt.HANDLE)
is_member = api("IsProcessInJob", wt.BOOL, wt.HANDLE, wt.HANDLE, ct.POINTER(wt.BOOL))
close = api("CloseHandle", wt.BOOL, wt.HANDLE)
create_mutex = api("CreateMutexW", wt.HANDLE, ct.c_void_p, wt.BOOL, wt.LPCWSTR)
wait = api("WaitForSingleObject", wt.DWORD, wt.HANDLE, wt.DWORD)
release = api("ReleaseMutex", wt.BOOL, wt.HANDLE)


class Basic(ct.Structure):
    _fields_ = [("process_time", ct.c_longlong), ("job_time", ct.c_longlong),
                ("flags", wt.DWORD), ("min_ws", ct.c_size_t), ("max_ws", ct.c_size_t),
                ("active", wt.DWORD), ("affinity", ct.c_size_t), ("priority", wt.DWORD),
                ("scheduling", wt.DWORD)]


class Limits(ct.Structure):
    _fields_ = [("basic", Basic), ("io", ct.c_ulonglong * 6),
                ("process_memory", ct.c_size_t), ("job_memory", ct.c_size_t),
                ("process_peak", ct.c_size_t), ("job_peak", ct.c_size_t)]


class CpuRate(ct.Structure):
    _fields_ = [("flags", wt.DWORD), ("rate", wt.DWORD)]


def require(ok):
    if not ok:
        raise ct.WinError(ct.get_last_error())


@contextmanager
def active_slot(check):
    """At most one product capture in analysis per Windows logon session."""
    handle = create_mutex(None, False, r"Local\PGOPCore-AST-1")
    require(handle)
    try:
        while True:
            check()
            result = wait(handle, 10)
            if result in (0, 128):  # An abandoned mutex is acquired by this thread.
                break
            if result != 258:
                raise OSError("AST_SLOT_UNAVAILABLE")
        try:
            check()
            yield
        finally:
            require(release(handle))
    finally:
        close(handle)


class WorkerJob:
    flags = 0x2000 | 0x100 | 8  # Kill on close, process commit, active process count.
    memory_bytes = 96 << 20

    def __init__(self):
        self.handle = create_job(None, None)
        require(self.handle)
        try:
            limits = Limits()
            limits.basic.flags = self.flags
            limits.basic.active = 1
            limits.process_memory = self.memory_bytes
            require(set_job(self.handle, 9, ct.byref(limits), ct.sizeof(limits)))
            rate = CpuRate(5, 1500)  # ENABLE | HARD_CAP, in hundredths of a percent.
            require(set_job(self.handle, 15, ct.byref(rate), ct.sizeof(rate)))
        except BaseException:
            self.close()
            raise

    def attach(self, process):
        require(assign(self.handle, int(process._handle)))
        self.verify_process(process)

    def verify_process(self, process):
        self.verify(int(process._handle))

    def verify(self, process):
        limits = Limits()
        member = wt.BOOL()
        rate = CpuRate()
        require(is_member(process, self.handle, ct.byref(member)))
        require(query_job(self.handle, 9, ct.byref(limits), ct.sizeof(limits), None))
        require(query_job(self.handle, 15, ct.byref(rate), ct.sizeof(rate), None))
        if (not member.value or limits.basic.flags & self.flags != self.flags
                or limits.basic.active != 1 or limits.process_memory != self.memory_bytes
                or (rate.flags, rate.rate) != (5, 1500)):
            raise ValueError("WORKER_LIMIT_UNCONFIRMED")

    def close(self):
        if self.handle:
            close(self.handle)
            self.handle = None
