"""Laboratory-only sequential client; owns handles, cancellation, bounds and validation."""
import ctypes as ct
from ctypes import wintypes
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import threading
import time
from meter import K, Memory, PS, ExtendedLimit, PROCESS
from pgopcore.runtime.candidate import static_ast_v2 as v
import ir

LIMIT=8<<20
class ProcMemory(ct.Structure):
    _fields_=Memory._fields_+[("private",ct.c_size_t)]
def memory(handle):
    x=ProcMemory()
    x.size=ct.sizeof(x)
    if not PS.GetProcessMemoryInfo(handle,ct.byref(x),x.size): raise ct.WinError(ct.get_last_error())
    return dict(working_set=x.ws,peak_working_set=x.peak_ws,private_commit=x.private,peak_commit=x.peak_page)
def frame(data): return struct.pack(">I",len(data))+data
def receive(pipe,limit,size=None):
    prefix=pipe.read(4)
    if len(prefix)!=4: raise ValueError("truncated response prefix")
    n=int.from_bytes(prefix,"big")
    if n>limit or (size is not None and n!=size): raise ValueError("response length")
    value=pipe.read(n)
    if len(value)!=n: raise ValueError("truncated response")
    return value
def unique(pairs):
    d=dict(pairs)
    if len(d)!=len(pairs): raise ValueError("duplicate response key")
    return d
class Declined(ValueError): pass
class Worker:
    def __init__(self,mode,exe,limit=96):
        self.mode,self.exe,self.limit=mode,exe,limit
        self.proc=self.job=None
        self.seq=0
        self.starts=[]
        self.exits=[]
        self.samples=[]
        self.lock=threading.Lock()
    def start(self):
        t=time.perf_counter()
        cmd=([str(self.exe)] if self.mode=="rust" else
             [sys.executable,"-I","-S","-B",str(Path(__file__).with_name("python_worker.py")),v.__file__])
        job=K.CreateJobObjectW(None,None)
        if not job: raise ct.WinError(ct.get_last_error())
        try:
            ext=ExtendedLimit()
            ext.basic.flags=0x100|0x2000|8
            ext.basic.active=1
            ext.process_limit=self.limit<<20
            if not K.SetInformationJobObject(job,9,ct.byref(ext),ct.sizeof(ext)): raise ct.WinError(ct.get_last_error())
            proc=subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            try:
                if not K.AssignProcessToJobObject(job,int(proc._handle)): raise ct.WinError(ct.get_last_error())
                got=ExtendedLimit()
                if (not K.QueryInformationJobObject(job,9,ct.byref(got),ct.sizeof(got),None)
                    or got.basic.flags & ext.basic.flags!=ext.basic.flags or got.basic.active!=1 or got.process_limit!=ext.process_limit):
                    raise RuntimeError("unconfirmed worker Job")
            except BaseException:
                proc.kill()
                proc.wait()
                proc.stdin.close()
                proc.stdout.close()
                raise
        except BaseException:
            K.CloseHandle(job)
            raise
        self.proc,self.job=proc,job
        self.starts.append(dict(pid=proc.pid,ms=1000*(time.perf_counter()-t),flags=got.basic.flags,
                                bytes=got.process_limit,active_limit=got.basic.active))
    def close(self,force=False):
        p=self.proc
        if p is None: return
        t=time.perf_counter()
        try:
            if force and p.poll() is None: p.kill()
            try: p.stdin.close()
            except OSError: pass
            try: p.wait(timeout=1)
            except subprocess.TimeoutExpired: pass
        finally:
            K.CloseHandle(self.job)
            p.wait(timeout=3)
            p.stdout.close()
            self.exits.append(dict(pid=p.pid,rc=p.returncode,ms=1000*(time.perf_counter()-t)))
            self.proc=self.job=None
    def capture(self,raw,path,sha,*,budgets=None,structural=True,timeout=None,cancelled=None):
        if not self.lock.acquire(False): raise ValueError("worker busy")
        try:
            return self._capture(raw,path,sha,budgets,structural,timeout,cancelled)
        finally:
            self.lock.release()
    def _capture(self,raw,path,sha,budgets,structural,timeout,cancelled):
        b=v._budgets(budgets)
        v.path_parts(path)
        if not structural or type(raw)!=bytes or len(raw)>b["bytes"] or v.digest(raw)!=sha: raise ValueError("input")
        deadline=time.monotonic()+min(b["timeout_seconds"],timeout if timeout is not None else 6)
        if cancelled and cancelled.is_set(): raise InterruptedError("cancelled")
        if self.proc is None: self.start()
        p=self.proc
        self.seq+=1
        h=dict(version=1,id=self.seq,size=len(raw),sha=sha,budgets=b)
        if self.mode=="python": h["path"]=path
        header=v.canonical(h)
        if len(header)>4096: raise ValueError("header")
        done=threading.Event()
        def watch():
            while not done.wait(.005):
                if time.monotonic()>=deadline or (cancelled and cancelled.is_set()):
                    if p.poll() is None: p.kill()
                    return
        thread=threading.Thread(target=watch)
        thread.start()
        try:
            p.stdin.write(frame(header)+frame(raw))
            p.stdin.flush()
            reply=json.loads(receive(p.stdout,4096 if self.mode=="python" else LIMIT),object_pairs_hook=unique)
            if type(reply)!=dict or type(reply.get("id"))!=int or reply["id"]!=self.seq or type(reply.get("version"))!=int or reply["version"]!=1:
                raise ValueError("unbound response")
            if "error" in reply:
                if self.mode=="rust" and set(reply)=={"id","version","error"} and reply["error"] in ("OUTSIDE_NATIVE_SCOPE","NATIVE_BUDGET","OUTPUT_BUDGET"):
                    if time.monotonic()>=deadline or (cancelled and cancelled.is_set()): raise InterruptedError("interrupted")
                    raise Declined(reply["error"])
                raise ValueError("worker error")
            if reply.get("sha")!=sha: raise ValueError("response hash")
            if self.mode=="python":
                if set(reply)!={"version","id","sha","size"} or type(reply["size"])!=int: raise ValueError("response metadata")
                report=v._read_transport(io.BytesIO(receive(p.stdout,LIMIT,reply["size"])),b)
                v.validate_report(report)
            else:
                if set(reply)!={"version","id","sha","extractor","rows"} or reply["extractor"]!=ir.EXTRACTOR: raise ValueError("IR metadata")
                tree=ir.tree(raw,reply["rows"],b)
                base=v._base(path,sha,len(raw),b)
                base.update(parser=ir.CHECKED_EXTRACTOR,python_version=sys.version.split()[0])
                report=v._project_tree(raw,path,sha,b,True,tree,base)
                v._validate_report(report,ir.CHECKED_EXTRACTOR)
                if len(v.canonical(report))>min(LIMIT,b["output_bytes"]): raise Declined("OUTPUT_BUDGET")
            if report["source"]!=dict(path=path,sha256=sha,bytes=len(raw)) or report["budgets"]!=b:
                raise ValueError("response binding")
            if time.monotonic()>=deadline or (cancelled and cancelled.is_set()) or p.poll() is not None: raise InterruptedError("interrupted")
            worker=memory(int(p._handle))
            owner=memory(PROCESS)
            self.samples.append(dict(id=self.seq,path=path,pid=p.pid,worker=worker,owner=owner,
                aggregate_private=worker["private_commit"]+owner["private_commit"],
                aggregate_ws_sum=worker["working_set"]+owner["working_set"]))
            return report
        except Declined:
            raise
        except BaseException:
            self.close(force=True)
            raise
        finally:
            done.set()
            thread.join()

