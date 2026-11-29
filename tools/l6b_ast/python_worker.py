"""Resident comparison worker. The trusted launcher supplies the installed reference module."""
import io
import json
import runpy
import struct
import sys
from contextlib import redirect_stdout
from types import SimpleNamespace

engine=runpy.run_path(sys.argv[1])
def frame(stream, limit, size=None):
    prefix=stream.read(4)
    if not prefix: return None
    if len(prefix)!=4: raise ValueError("prefix")
    n=int.from_bytes(prefix,"big")
    if n>limit or (size is not None and size!=n): raise ValueError("length")
    data=stream.read(n)
    if len(data)!=n: raise ValueError("truncated")
    return data
def send(data):
    sys.stdout.buffer.write(struct.pack(">I",len(data)))
    sys.stdout.buffer.write(data)
def object_pairs(pairs):
    obj=dict(pairs)
    if len(obj)!=len(pairs): raise ValueError("duplicate key")
    return obj
def request(h,last):
    if set(h)!={"id","version","size","sha","path","budgets"} or type(h["id"]) is not int or h["id"]<=last or type(h["version"]) is not int or h["version"]!=1:
        raise ValueError("metadata")
    b=engine["_budgets"](h["budgets"])
    if h["budgets"]!=b or type(h["size"]) is not int or not 0<=h["size"]<=b["bytes"]: raise ValueError("size")
    engine["path_parts"](h["path"])
    raw=frame(sys.stdin.buffer,b["bytes"],h["size"])
    if raw is None or engine["digest"](raw)!=h["sha"]: raise ValueError("hash")
    report=engine["_analyze"](raw,h["path"],h["sha"],b,True)
    out=io.BytesIO()
    with redirect_stdout(SimpleNamespace(buffer=out)):
        engine["_write_transport"](report,b,8<<20)
    send(engine["canonical"](dict(id=h["id"],version=1,sha=h["sha"],size=out.tell())))
    send(out.getbuffer())
    sys.stdout.buffer.flush()
    return h["id"]
last=0
try:
    while (header:=frame(sys.stdin.buffer,4096)) is not None:
        last=request(json.loads(header,object_pairs_hook=object_pairs),last)
except (ValueError,KeyError,TypeError,MemoryError,RecursionError):
    send(engine["canonical"](dict(version=1,id=0,error="INVALID_OR_RESOURCE")))
    sys.stdout.buffer.flush()

