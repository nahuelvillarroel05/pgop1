"""Opt-in source-only API for the experimental L8 resolver."""
from collections.abc import Mapping
from .composition import U, evaluate, key, normalize_probe, plan, requested_probes
from .evidence import source_lines, canonical, checked_result, hash_bytes, validate_current
from .recovery import retrieve
from .. import workspace_search
from ..source_guard import guard
from ..structural_index import ERRORS

class Catalogue(Mapping):
    def __init__(self,session):
        self.session=session
        self.pins={}
        with session.engine.registry() as (_,rows):
            self.identities={p:key([session.engine.authority,r["identity"],r["times"],r["sha256"]]) for p,r in rows.items()}
    def __iter__(self):return iter(self.identities)
    def __len__(self):return len(self.identities)
    def __contains__(self,path):return path in self.identities
    def __getitem__(self,path):
        expected=self.identities[path]
        with self.session._lock, self.session.engine.registry() as (registry,rows):
            if self.session.closed:raise PermissionError("SESSION_CLOSED")
            row=rows.get(path)
            if row is None or key([self.session.engine.authority,row["identity"],row["times"],row["sha256"]])!=expected:
                raise PermissionError("SOURCE_NO_LONGER_CURRENT")
            _,raw,_=workspace_search.capture_file(registry.root,path,row=row)
            guard(raw,path)
            self.pins[path]=expected
            return raw

class _Wire:
    def __init__(self,session):self.session=session
    def tool(self,op,args):return self.session.run({"op":op,**args})

class AutonomousResolver:
    """Use a caller-owned AgentSession. Each call independently acquires current sources."""
    def __init__(self,session):
        self.session=session
    def resolve(self,request):
        if self.session.closed:return {"verdict":U,"mode":"BLOCKED","reason":"SESSION_CLOSED"}
        if isinstance(request,str):task={"text":request}
        elif isinstance(request,list):task={"predicates":request}
        elif isinstance(request,dict) and set(request)=={"operator","claims"}:task={"expression":request}
        elif isinstance(request,dict) and set(request)=={"path","claim"}:task={"predicate":request}
        else:task=request
        if not isinstance(task,dict):return {"verdict":U,"mode":"BLOCKED","reason":"INVALID_REQUEST"}
        if "text" in task and any(k in task for k in ("predicate","predicates","expression")):
            return {"verdict":U,"mode":"BLOCKED","reason":"CONFLICTING_TEXT_AND_STRUCTURE"}
        if set(task)-{"id","text","predicate","predicates","expression","paths","declared_subclaims"}:
            return {"verdict":U,"mode":"BLOCKED","reason":"INVALID_REQUEST_FIELDS"}
        try:
            from ..agent_session import bounded_request_frame
            bounded_request_frame(task)
            paths=task.get("paths",[])
            if not isinstance(paths,list) or len(paths)>8 or any(not isinstance(p,str) for p in paths):
                raise ValueError("INVALID_PATHS")
            with self.session._lock:
                if self.session.closed:raise ValueError("SESSION_CLOSED")
                files=Catalogue(self.session)
            if any(p not in files for p in paths):raise ValueError("INELIGIBLE_PATH")
            pl=plan(task,files)
            probes=list(requested_probes([pl]).items())
            wire=_Wire(self.session); admitted={}
            for start in range(0,len(probes),6):
                batch=probes[start:start+6]
                requests=[{"id":f"p{i}",**p} for i,(_,p) in enumerate(batch)]
                compact=wire.tool("verify_claims",{"claims":requests,"profile":"compact"})
                rid=compact.get("receipt_id")
                receipt=wire.tool("get_evidence",{"receipt_id":rid}) if rid else {}
                for i,(token,probe) in enumerate(batch):
                    p=probe["path"];raw=files[p]
                    row,_=checked_result(f"p{i}",probe,{"report":compact,"receipt":receipt},{p:raw},{p:raw})
                    if row:admitted[token]=row
            pin=lambda row:validate_current(wire,row)
            initial=evaluate(pl,admitted,pin)
            pending=[{"id":str(i),"text":pl["leaves"][i]["open"],"paths":paths} for i in initial["pending"]]
            recovery=retrieve(pending,files,{"files":5,"bytes":3600,"lines":36},{}) if pending else {"sources":[],"line_count":0,"utf8_bytes":0}
            # Receipt and retrieval releases have distinct checks, including withdrawals after discovery.
            for fragment in recovery["sources"]:
                raw=files[fragment["path"]];lines=source_lines(raw)
                if not all(lines[n-1]==s for n,s in fragment["lines"]):raise ValueError("STALE_RETRIEVAL")
            hints=[]
            for p in pl["hints"]:
                row=admitted.get(key(p))
                if row:
                    if not pin(row)["current"]:raise ValueError("STALE_SUBCLAIM")
                    hints.append(row)
            final=evaluate(pl,admitted,pin)
            if final["mode"]=="BLOCKED" or final["pending"]!=initial["pending"]:
                return {"verdict":U,"mode":"BLOCKED","reason":"CURRENT_EVIDENCE_UNAVAILABLE"}
            return {**final,"verified_hints":hints,"recovery":recovery}
        except (*ERRORS,TypeError,KeyError,RecursionError,IndexError) as exc:
            return {"verdict":U,"mode":"BLOCKED","reason":str(exc)[:200]}
