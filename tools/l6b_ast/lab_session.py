"""Test-only injection at the authorized-bytes boundary. One session, one active worker."""
import time
from unittest.mock import patch
from pgopcore import structural_index as index
from pgopcore.agent_session import AgentSession
from client import Worker, Declined
from ir import EXTRACTOR

class LabSession(AgentSession):
    def __init__(self,root,group,exe):
        super().__init__(root)
        self.group=group
        self.native=Worker("rust" if group=="C" else "python",exe)
        self.reference=Worker("python",None)
        self.actual={}
        self.dispatch=[]
        self.last=None
        self.cancel=None
        self.original_source=self.engine.source
        self.engine.source=self.source
    def run(self,*args,cancelled=None,**kwargs):
        self.cancel=cancelled
        try: return super().run(*args,cancelled=cancelled,**kwargs)
        finally: self.cancel=None
    def _close(self):
        try:
            self.native.close()
            self.reference.close()
        finally:
            self.actual.clear()
            super()._close()
    def source(self,reg,row,budgets,stats,*,deadline=None):
        self.last=None
        with patch.object(index.v2,"analyze_captured",self.analyze),patch.object(index,"EXTRACTOR","l6b-lab-"+self.group):
            envelope,facts,raw=self.original_source(reg,row,budgets,stats,deadline=deadline)
        p=row["path"]
        if facts is not None:
            if self.last:
                self.actual[p]=(envelope["capture_id"],index.v2.canonical(budgets),self.last)
            identity,bb,actual=self.actual[p]
            if (identity,bb)!=(envelope["capture_id"],index.v2.canonical(budgets)): raise ValueError("cache provenance")
            envelope["extractor"]=actual
            if actual==EXTRACTOR: envelope["grammar"]=["littrs-ruff","PY314"]
        else:
            self.actual.pop(p,None)
        return envelope,facts,raw
    def analyze(self,raw,path,sha,**opts):
        t=time.monotonic()
        duration=opts["budgets"]["timeout_seconds"]
        timeout=opts.get("timeout")
        stop=t+min(duration,timeout if timeout is not None else duration)
        try:
            report=self.native.capture(raw,path,sha,cancelled=self.cancel,**opts)
            kind=self.native.mode
        except Declined as exc:
            if self.group!="C": raise
            self.dispatch.append(dict(path=path,backend="native_declined",reason=str(exc),seconds=time.monotonic()-t))
            self.native.close()
            t=time.monotonic()
            if stop<=t: raise TimeoutError("deadline")
            opts["timeout"]=stop-t
            try: report=self.reference.capture(raw,path,sha,cancelled=self.cancel,**opts)
            finally: self.reference.close()
            kind="python_one_shot_fallback"
        self.last=EXTRACTOR if kind=="rust" else "pgop.structural.ast-v2.3"
        self.dispatch.append(dict(path=path,backend=kind,snapshot=report["snapshot_id"],seconds=time.monotonic()-t))
        return report

