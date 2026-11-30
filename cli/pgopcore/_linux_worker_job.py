"""One resident parser under a user-delegated cgroup v2 service."""
import math
import os
from pathlib import Path
import uuid


class WorkerJob:
    memory_bytes = 96 << 20

    def __init__(self):
        base = Path("/sys/fs/cgroup")
        owner = base / Path("/proc/self/cgroup").read_text().strip().split("::")[1].lstrip("/")
        parent = owner.parent
        if owner.name != "controller" or not parent.name.endswith(".service"):
            raise ValueError("RESIDENT_REQUIRES_DELEGATED_CGROUP")
        quota, period = (parent / "cpu.max").read_text().split()
        if quota == "max" or int(quota)/int(period) > .15 * os.cpu_count():
            raise ValueError("RESIDENT_REQUIRES_BOUNDED_SERVICE")
        self.group = parent / ("pgop-worker-" + uuid.uuid4().hex)
        self.group.mkdir()
        try:
            self.cpu = min(100000, math.floor(os.cpu_count()*15000))
            for name, value in (("pids.max","1"), ("memory.max",str(self.memory_bytes)),
                                ("memory.swap.max","0"), ("cpu.max",f"{self.cpu} 100000")):
                (self.group/name).write_text(value)
        except BaseException:
            self.group.rmdir()
            raise

    def attach(self, process):
        (self.group/"cgroup.procs").write_text(str(process.pid))
        self.verify_process(process)

    def verify_process(self, process):
        location = Path(f"/proc/{process.pid}/cgroup").read_text().strip().split("::")[1]
        if (process.poll() is not None or Path("/sys/fs/cgroup")/location.lstrip("/") != self.group
                or (self.group/"cgroup.procs").read_text().split() != [str(process.pid)]
                or (self.group/"pids.max").read_text().strip() != "1"
                or (self.group/"cpu.max").read_text().split() != [str(self.cpu),"100000"]
                or int((self.group/"memory.max").read_text()) != self.memory_bytes
                or int((self.group/"memory.swap.max").read_text()) != 0):
            raise ValueError("WORKER_CGROUP_UNQUALIFIED")

    def close(self):
        if (self.group/"cgroup.procs").read_text().strip():
            raise RuntimeError("WORKER_RETIREMENT_UNCONFIRMED")
        self.group.rmdir()
