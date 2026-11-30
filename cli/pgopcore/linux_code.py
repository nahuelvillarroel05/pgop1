"""Bind the installed Linux capture path to the reviewed package files."""
import os
from pathlib import Path
from .runtime.candidate.linux_capture import LinuxCaptureSession
from .runtime.candidate.linux_identity_probe import inspect_identity
from .runtime.candidate.selection_contract_v1 import canonical, digest

FILES = ("linux_sources.py", "source_guard.py", "source_paths.py", "workspace.py",
         "_linux_worker_job.py", "resident.py", "structural_index.py", "agent_session.py",
         "runtime/candidate/selection_contract_v1.py", "runtime/candidate/acquisition_text_v1.py",
         "runtime/candidate/linux_capture.py", "runtime/candidate/linux_identity_probe.py",
         "runtime/candidate/resident_worker.py", "runtime/candidate/resident_protocol.py",
         "runtime/candidate/static_ast_v2.py", "runtime/candidate/windows_safe_io_v2.py",
         "structural_claims.py", "text_bytes.py", "experimental_l8/api.py",
         "experimental_l8/composition.py", "experimental_l8/evidence.py", "experimental_l8/implementation.py",
         "experimental_l8/lexical.py", "experimental_l8/recovery.py")
EXPECTED = "0626ff29bf99bd503ad081354d69edc2c40e585c49b5bfc3ceaa856a58be2750"


class CodeBinding:
    def __init__(self):
        self.root = os.open(Path(__file__).resolve().parent, os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            session = LinuxCaptureSession(self.root)
            self.identities = {}
            hashes = {}
            try:
                for path in FILES:
                    before = inspect_identity(self.root,path)
                    _,receipt = session.capture(session.grant(path))
                    self.identities[path] = before
                    hashes[path] = receipt.sha256
                if digest(canonical(hashes)) != EXPECTED:
                    raise ValueError("CODE_CHANGED")
                self.verify()
            finally:
                session.close()
        except BaseException:
            self.close()
            raise

    def verify(self):
        if not os.path.samestat(os.fstat(self.root), Path(__file__).resolve().parent.stat()):
            raise ValueError("CODE_ROOT_CHANGED")
        for path,expected in self.identities.items():
            if inspect_identity(self.root,path) != expected:
                raise ValueError("CODE_CHANGED")

    def close(self):
        if self.root is not None:
            os.close(self.root)
            self.root = None
