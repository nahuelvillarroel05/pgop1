"""Opt-in source-only API for the experimental L8 resolver."""
from collections.abc import Mapping
from .composition import U, evaluate, key, normalize_probe, plan, requested_probes
from .evidence import source_lines, canonical, checked_result, hash_bytes, validate_current, validate_group
from .recovery import retrieve
from .implementation import anchor, derive
from ..source_guard import guard
from ..structural_index import ERRORS

class Catalogue(Mapping):
    def __init__(self,session):
        self.session=session
        self.pins={}
        self.witness_bytes = {}
        self.generation = session.engine.linux.revision if session.engine.linux else None
        with session.engine.registry() as (_,rows):
            self.identities={p:key([session.engine.authority,r["identity"],r["times"],r["sha256"]]) for p,r in rows.items()}
    def check_release(self):
        # The owning session lock serializes completed generation changes. A pending
        # revocation/close also cancels this publication, even while waiting for it.
        if (self.session.closed or self.session._closing.is_set() or self.session._revoking.is_set()
                or self.generation is not None and self.session.engine.linux.revision != self.generation):
            raise PermissionError("SOURCE_AUTHORIZATION_CHANGED")

    def witness_source(self, path, capture):
        """Private immutable input for reconstructing a receipt. Never a release check."""
        if self.generation is None or not capture.get("capture_id") or not capture.get("sha256"):
            return self[path]
        with self.session._lock:
            self.check_release()
            token = (self.session.session_id, self.generation, self.identities[path],
                     path, capture["capture_id"], capture["sha256"])
            if token in self.witness_bytes:
                return self.witness_bytes[token]
        raw = self[path]
        if len(raw) <= 65536 and hash_bytes(raw) == capture["sha256"]:
            self.witness_bytes[token] = raw
        return raw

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
            raw=self.session.engine.read_source(registry,row)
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
            requested=requested_probes([pl])
            semantics={k:p for k,p in requested.items() if p["claim"].get("kind")=="implementation"}
            base={k:p for k,p in requested.items() if k not in semantics}
            for p in semantics.values():
                a=anchor(p)
                base[key(a)]=a
            probes=list(base.items())
            analyses={}
            failures={}
            wire=_Wire(self.session); admitted={}
            for start in range(0,len(probes),6):
                batch=probes[start:start+6]
                requests=[{"id":f"p{i}",**p} for i,(_,p) in enumerate(batch)]
                compact=wire.tool("verify_claims",{"claims":requests,"profile":"compact"})
                rid=compact.get("receipt_id")
                receipt=wire.tool("get_evidence",{"receipt_id":rid}) if rid else {}
                for i,(token,probe) in enumerate(batch):
                    p=probe["path"];raw=files.witness_source(p, receipt.get("captures", {}).get(p, {}))
                    row,_=checked_result(f"p{i}",probe,{"report":compact,"receipt":receipt},{p:raw},{p:raw},analyses)
                    if row:admitted[token]=row
            for token,probe in semantics.items():
                parent=admitted.get(key(anchor(probe)))
                if parent is not None and not validate_current(wire,parent)["current"]:
                    raise ValueError("STALE_IMPLEMENTATION_ANCHOR")
                if parent is None:
                    failures[token]="CURRENT_DECLARATION_UNAVAILABLE"
                    continue
                row,why=derive(probe,parent,files.witness_source(probe["path"], parent["capture"]),analyses)
                if row:
                    admitted[token]=row
                else:
                    failures[token]=why
            pin=lambda row:validate_current(wire,row.get("anchor_row",row))
            def evaluate_phase():
                # This map is discarded after each evaluation. Native proof identity,
                # original receipt and source must match before obligations can share work.
                groups = {}
                for spec in pl["leaves"]:
                    if "probe" not in spec:
                        continue
                    row = admitted.get(key(spec["probe"]))
                    if row is None:
                        continue
                    native = row.get("anchor_row", row)
                    group = groups.setdefault((native["receipt_id"], native["capture"]["path"]), {})
                    group[id(native)] = native
                checked = {}
                for group in groups.values():
                    checked.update(zip(group, validate_group(wire, list(group.values())), strict=True))
                return evaluate(pl, admitted, lambda row: checked[id(row.get("anchor_row", row))])
            # A closed plan has no recovery dependencies. Its only evaluation can
            # run at release, after derivation. Open plans retain both evaluations.
            initial_pending = (evaluate_phase()["pending"] if any("open" in s for s in pl["leaves"]) else [])
            pending=[{"id":str(i),"text":pl["leaves"][i]["open"],"paths":paths} for i in initial_pending]
            recovery=retrieve(pending,files,{"files":5,"bytes":3600,"lines":36},analyses) if pending else {"sources":[],"line_count":0,"utf8_bytes":0}
            # Receipt and retrieval releases have distinct checks, including withdrawals after discovery.
            for fragment in recovery["sources"]:
                raw=files[fragment["path"]];lines=source_lines(raw)
                if not all(lines[n-1]==s for n,s in fragment["lines"]):raise ValueError("STALE_RETRIEVAL")
            hints=[]
            for p in pl["hints"]:
                row=admitted.get(key(p))
                if row:
                    if not pin(row)["current"]:raise ValueError("STALE_SUBCLAIM")
                    hints.append({k:v for k,v in row.items() if k!="anchor_row"})
            final=evaluate_phase()
            if failures and not any(leaf["source"]=="STALE" for leaf in final["leaves"]):
                final["unresolved_predicates"]=[{"predicate":semantics[k],"reason":v} for k,v in failures.items()]
            if ((final["mode"]=="BLOCKED" and not final.get("unresolved_predicates"))
                    or final["pending"]!=initial_pending):
                return {"verdict":U,"mode":"BLOCKED","reason":"CURRENT_EVIDENCE_UNAVAILABLE"}
            with self.session._lock:
                files.check_release()
                return {**final,"verified_hints":hints,"recovery":recovery}
        except (*ERRORS,TypeError,KeyError,RecursionError,IndexError) as exc:
            return {"verdict":U,"mode":"BLOCKED","reason":str(exc)[:200]}
