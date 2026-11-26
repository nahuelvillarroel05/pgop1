"""Portable metadata envelopes. A hash identifies bytes, never an external author."""
import json
import re
import sys
from datetime import datetime

from . import context_local as local, context_local_store as store, context_references as refs
from . import workspace as ws, workspace_search as search
from .panel import guarded_project

SCHEMA = "pgop.context-transfer.v1"
MAX_PACKAGE = 64 * 1024
REF = re.compile(r"ref-[0-9a-f]{64}")
SPAN = {"utf8_bytes", "markdown_section", "markdown_front_matter", "python_declaration", "paragraph"}

def require(condition):
    if not condition:
        raise local.context_error("INVALID_PACKAGE", "El paquete no cumple el contrato de transporte.")

def physical(value):
    ws.text.identity(value)

def timestamp(value):
    require(type(value) is str and len(value) <= 35)
    dt = datetime.fromisoformat(value)
    require(dt.utcoffset() is not None and dt.utcoffset().total_seconds() == 0)

def check_selector(selector, source):
    kind = selector["kind"]
    if kind in SPAN:
        require(set(selector) == {"kind","byte_start","byte_end","line_start","line_end"})
        require(all(type(selector[k]) is int for k in selector if k != "kind"))
        require(0 <= selector["byte_start"] < selector["byte_end"] <= source["bytes"])
        require(selector["byte_end"] - selector["byte_start"] <= local.MAX_FRAGMENT_BYTES)
        require(1 <= selector["line_start"] <= selector["line_end"] <= ws.LIMITS["source_lines"])
    elif kind == "json_pointer":
        require(source["path"].endswith(".json") and set(selector) == {"kind","pointer"})
        require(isinstance(selector["pointer"],str) and (not selector["pointer"] or selector["pointer"].startswith("/")))
    elif kind == "csv_record":
        fields = {"kind","delimiter","record","line_start","line_end"}
        require(source["path"].endswith(".csv") and set(selector) in (fields,fields|{"column"}))
        require(selector["delimiter"] in local.views.DELIMITERS)
        require(1 <= selector["line_start"] <= selector["line_end"] <= ws.LIMITS["source_lines"])
        require(all(type(selector[k]) is int and selector[k] >= 1 for k in selector.keys()-{"kind","delimiter"}))
    else:
        require(False)

def validate(envelope):
    try:
        require(set(envelope) == {"schema","sha256","payload"} and envelope["schema"] == SCHEMA)
        p = envelope["payload"]
        require(len(store.canonical_json(p)) <= MAX_PACKAGE and envelope["sha256"] == refs.digest(p))
        require(set(p) == {"origin","history","revoked","transfers"})
        o = p["origin"]
        require(set(o) == {"id","project","store","name","purpose","stored_at","consent_receipt",
                           "extractor_code_sha256","entries","supersedes","authority_scope"})
        require(store.ID.fullmatch(o["id"]) and o["authority_scope"] == store.AUTHORITY)
        require(ws.contract.hash_value(o["extractor_code_sha256"]) and re.fullmatch("[a-f0-9]{32}",o["consent_receipt"]))
        require(set(o["project"]) == {"path","identity"})
        ws.io.absolute(o["project"]["path"])
        physical(o["project"]["identity"])
        require(ws.contract.hash_value(o["store"]))
        require(local.text_label(o["name"],80) == o["name"] and local.text_label(o["purpose"],240) == o["purpose"])
        timestamp(o["stored_at"])
        require(type(p["revoked"]) is bool and type(o["entries"]) is list and 1 <= len(o["entries"]) <= local.MAX_SELECTIONS)
        for entry in o["entries"]:
            require(set(entry) == {"source","selector","checked_at","projection_sha256"} and ws.contract.hash_value(entry["projection_sha256"]))
            timestamp(entry["checked_at"])
            s = entry["source"]
            require(set(s) == {"path","sha256","bytes","identity","times","policy"})
            ws.text.path(s["path"])
            require(type(s["bytes"]) is int and 0 <= s["bytes"] <= ws.LIMITS["source_bytes"] and ws.contract.hash_value(s["sha256"]))
            physical(s["identity"])
            require(type(s["times"]) is list and len(s["times"]) == 3 and all(type(v) is int for v in s["times"]))
            require(s["policy"] in {ws.POLICY,ws.TEXT_POLICY,ws.BOM_POLICY})
            check_selector(entry["selector"],s)
        history = p["history"]
        require(type(history) is list and 1 <= len(history) <= store.MAX_RECORDS)
        parent = None
        seen = set()
        for h in history:
            require(set(h) == {"id","supersedes","event_sha256","stored_at","revoked_at"})
            require(store.ID.fullmatch(h["id"]) and h["id"] not in seen and h["supersedes"] == parent and ws.contract.hash_value(h["event_sha256"]))
            timestamp(h["stored_at"])
            if h["revoked_at"] is not None:
                timestamp(h["revoked_at"])
            seen.add(h["id"])
            parent = h["id"]
        require(parent == o["id"] and h["supersedes"] == o["supersedes"] and h["stored_at"] == o["stored_at"])
        require(h["revoked_at"] is None or p["revoked"])
        require(type(p["transfers"]) is list and len(p["transfers"]) <= 16)
        for step in p["transfers"]:
            require(set(step) == {"package_sha256","binding_sha256","imported_at","revoked_at"})
            require(all(ws.contract.hash_value(step[k]) for k in ("package_sha256","binding_sha256")))
            timestamp(step["imported_at"])
            if step["revoked_at"] is not None:
                timestamp(step["revoked_at"])
                require(p["revoked"])
        return p
    except (KeyError,TypeError,AttributeError,ValueError,RecursionError,ws.io.SafeIOError) as exc:
        raise local.context_error("INVALID_PACKAGE","Los datos del paquete son inválidos.") from exc

def envelope(payload):
    return {"schema": SCHEMA,"sha256": refs.digest(payload),"payload": payload}

def export(engine, project, key):
    record = engine.observation(project,key)
    if isinstance(engine, Imports):
        p = record["package"]
        require(len(p["transfers"]) < 16)
        step = {"package_sha256":refs.digest(p),"binding_sha256":refs.digest([record["project"],engine.binding,record["bindings"]]),
                "imported_at":record["stored_at"],"revoked_at":engine.revocation_times.get(key)}
        history = [{**h, "revoked_at": h["revoked_at"] or engine.origin_revocations.get((p["origin"]["store"], h["id"]))}
                   for h in p["history"]]
        return envelope({**p,"history":history,"revoked":engine.is_revoked(key),"transfers":[*p["transfers"],step]})
    fields = ("id","project","name","purpose","stored_at","consent_receipt","extractor_code_sha256","supersedes","authority_scope")
    origin = {**{k:record[k] for k in fields},"entries":[refs.descriptor(e) for e in record["entries"]],"store":refs.digest(engine.binding)}
    history = []
    cursor = record
    while cursor:
        history.append({k:cursor[k] for k in ("id","supersedes","stored_at")} |
                       {"event_sha256":refs.digest(cursor),"revoked_at":engine.revocation_times.get(cursor["id"])})
        cursor = engine.records.get(cursor["supersedes"])
    return envelope({"origin":origin,"revoked":key in engine.revoked,"history":history[::-1],"transfers":[]})

def import_id(project, anchor, package, bindings):
    return "ref-" + refs.digest([project, anchor, refs.digest(package), bindings])

class Imports(store.Engine):
    directory_name = ".pgop-import-v1"
    schema = "pgop.context-import-store.v1"

    def rebuild_index(self):
        self.origin_revocations = {}
        return super().rebuild_index()

    def known_revoked(self, origin):
        return (origin["store"], origin["id"]) in self.origin_revocations

    def is_revoked(self, key):
        return self.known_revoked(self.records[key]["package"]["origin"])

    def list_bindings(self, project, native):
        rows = self.query(project)
        for row in rows:
            origin = self.records[row["id"]]["package"]["origin"]
            if (origin["store"],origin["id"]) in native:
                row["state"] = "REVOKED"
        return rows

    def observation(self, project, key):
        row = self.records.get(key)
        if not REF.fullmatch(key) or row is None or row["project"] != project:
            raise local.context_error("CONTEXT_NOT_FOUND","Elegí un contexto importado de este proyecto.")
        return row

    def apply(self, event):
        if event.get("type") == "revoke":
            super().apply(event)
            origin = self.records[event["id"]]["package"]["origin"]
            self.origin_revocations.setdefault((origin["store"], origin["id"]), event["revoked_at"])
            return
        require(event["type"] == "import" and event["schema"] == self.schema)
        p = validate(envelope(event["package"]))
        key = import_id(event["project"],self.binding,p,event["bindings"])
        require(event["id"] == key and key not in self.records and len(self.records) < store.MAX_RECORDS)
        require(len(event["bindings"]) == len(p["origin"]["entries"]))
        for identity in event["bindings"]:
            if identity is not None:
                physical(identity)
        self.records[key] = event
        origin = p["origin"]
        for item in p["history"]:
            if item["revoked_at"] is not None:
                self.origin_revocations.setdefault((origin["store"], item["id"]), item["revoked_at"])
        if p["revoked"] or event["known_revoked"]:
            self.revoked.add(key)
            self.revocation_times[key] = event["stored_at"]
            self.origin_revocations.setdefault((origin["store"], origin["id"]), event["stored_at"])

def read_input():
    def unique(pairs):
        d = dict(pairs)
        require(len(d) == len(pairs))
        return d
    raw = sys.stdin.buffer.read(2 * MAX_PACKAGE + 1)
    require(len(raw) <= 2 * MAX_PACKAGE)
    try:
        return validate(json.loads(raw.decode("utf8"),object_pairs_hook=unique))
    except (UnicodeError,ValueError,RecursionError) as exc:
        raise local.context_error("INVALID_PACKAGE","Se esperaba un paquete JSON UTF-8.") from exc

def native_revocations(root, parent):
    # Only the two destinations explicitly selected by the current operator are opened.
    try:
        with store.open_store(parent,root) as engine:
            store_pin = refs.digest(engine.binding)
            return {(store_pin, key): when for key, when in engine.revocation_times.items()}
    except ws.WorkspaceError as exc:
        if exc.code != "STORE_NOT_FOUND":
            raise
        return {}

def local_revoked(root, parent, origin):
    return (origin["store"], origin["id"]) in native_revocations(root, parent)

def import_package(args, root, parent):
    p = read_input()
    origin = p["origin"]
    project = local.project_binding(root)
    dest = store.destination_identity(parent,Imports.directory_name)
    revoked = p["revoked"] or local_revoked(root,parent,origin)
    head = None
    if dest["store"] is not None:
        with store.open_store(parent,root,engine_type=Imports,expected=dest) as existing:
            revoked = revoked or existing.known_revoked(origin)
            head = existing.parent
    bindings = []
    for entry in origin["entries"]:
        identity = None
        if not revoked:
            try:
                meta = search.preview_file(root,entry["source"]["path"])
                identity = list(meta.identity)
            except (ws.io.SafeIOError,OSError,ValueError,ws.WorkspaceError):
                pass
        bindings.append(identity)
    root.validate()
    plan = {"package_sha256":refs.digest(p),"project":project,"destination":parent,"destination_identity":dest,
            "bindings":bindings,"revoked":revoked,"journal_head":head}
    token = refs.digest(plan)
    if args.context_action == "preview-import":
        return {**plan,"confirm":token,"origin_id":origin["id"],"name":origin["name"],
                "reported_revocations":[h["id"] for h in p["history"] if h["revoked_at"] is not None],
                "paths":[e["source"]["path"] for e in origin["entries"]],
                "external_authenticity":"UNVERIFIED","message":"Revisá las rutas y el destino. Confirmación · "+token}
    if args.confirm != token:
        raise local.context_error("CONSENT_REQUIRED","Repetí la vista previa en este destino.")
    with store.open_store(parent,root,write=True,create=True,expected=dest,engine_type=Imports) as engine:
        if engine.parent != head:
            raise store.changed_destination()
        key = import_id(project,engine.binding,p,bindings)
        revoked = revoked or engine.known_revoked(origin)
        if revoked:
            key = next((k for k,r in engine.records.items()
                        if r["project"] == project and r["package"] == p),key)
        if key in engine.records:
            require(engine.records[key]["package"]["origin"] == origin)
            if revoked:
                engine.revoke(project,key)
        else:
            require(len(engine.records) < store.MAX_RECORDS)
            require(len({tuple(r["project"]["identity"]) for r in engine.records.values()} | {tuple(project["identity"])}) <= store.MAX_ROOTS)
            engine.commit({"type":"import","id":key,"project":project,"package":p,"bindings":bindings,"known_revoked":revoked,
                           "name":origin["name"],"stored_at":ws.now(),"supersedes":None})
        return {"id":key,"revoked":engine.known_revoked(origin),"external_authenticity":"UNVERIFIED","message":"Vinculación local · "+key}

def dispatch(args):
    local.check_code()
    with guarded_project(args.project) as (root,_):
        parent = store.store_parent(args.store_parent)
        project = local.project_binding(root)
        if args.context_action in {"preview-import","import"}:
            return import_package(args,root,parent)
        imported = args.context_action == "list-imports" or args.id.startswith("ref-")
        with store.open_store(parent,root,engine_type=Imports if imported else None,write=args.context_action=="revoke") as engine:
            if args.context_action == "list-imports":
                rows = engine.list_bindings(project, native_revocations(root,parent))
                return {"contexts":rows,"message":"\n".join(r["name"]+" · "+r["state"]+" · "+r["id"] for r in rows)}
            if args.context_action == "revoke":
                return engine.revoke(project,args.id)
            package = export(engine,project,args.id)
            if imported:
                payload = package["payload"]
                origin = payload["origin"]
                known = native_revocations(root,parent)
                history = [{**h, "revoked_at": h["revoked_at"] or known.get((origin["store"],h["id"]))}
                           for h in payload["history"]]
                package = envelope({**payload, "history":history, "revoked":payload["revoked"] or
                                    (origin["store"],origin["id"]) in known})
            validate(package)
            return {"package":package,"message":"Exportá data.package con --json.","external_authenticity":"UNVERIFIED"}
