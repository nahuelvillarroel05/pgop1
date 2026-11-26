"""Portable metadata envelopes. A hash identifies bytes, never an external author."""
import json
import re
import sys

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
        local.text_label(o["name"],80)
        local.text_label(o["purpose"],240)
        require(type(p["revoked"]) is bool and type(o["entries"]) is list and 1 <= len(o["entries"]) <= local.MAX_SELECTIONS)
        for entry in o["entries"]:
            require(set(entry) == {"source","selector","checked_at","projection_sha256"} and ws.contract.hash_value(entry["projection_sha256"]))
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
            require(type(h["stored_at"]) is str and (h["revoked_at"] is None or type(h["revoked_at"]) is str))
            seen.add(h["id"])
            parent = h["id"]
        require(parent == o["id"] and h["supersedes"] == o["supersedes"] and h["stored_at"] == o["stored_at"])
        require(h["revoked_at"] is None or p["revoked"])
        require(type(p["transfers"]) is list and len(p["transfers"]) <= 16)
        for step in p["transfers"]:
            require(set(step) == {"package_sha256","binding_sha256","imported_at","revoked_at"})
            require(all(ws.contract.hash_value(step[k]) for k in ("package_sha256","binding_sha256")))
            require(type(step["imported_at"]) is str and (step["revoked_at"] is None or type(step["revoked_at"]) is str and p["revoked"]))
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
        return envelope({**p,"revoked":engine.known_revoked(p["origin"]),"transfers":[*p["transfers"],step]})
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

    def known_revoked(self, origin):
        return any(self.records[k]["package"]["origin"]["store"] == origin["store"]
                   and self.records[k]["package"]["origin"]["id"] == origin["id"] for k in self.revoked)

    def observation(self, project, key):
        row = self.records.get(key)
        if not REF.fullmatch(key) or row is None or row["project"] != project:
            raise local.context_error("CONTEXT_NOT_FOUND","Elegí un contexto importado de este proyecto.")
        return row

    def apply(self, event):
        if event.get("type") == "revoke":
            return super().apply(event)
        require(event["type"] == "import" and event["schema"] == self.schema)
        p = validate(envelope(event["package"]))
        key = import_id(event["project"],self.binding,p,event["bindings"])
        require(event["id"] == key and key not in self.records and len(self.records) < store.MAX_RECORDS)
        require(len(event["bindings"]) == len(p["origin"]["entries"]))
        for identity in event["bindings"]:
            if identity is not None:
                physical(identity)
        self.records[key] = event
        if p["revoked"] or event["known_revoked"]:
            self.revoked.add(key)
            self.revocation_times[key] = event["stored_at"]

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

def local_revoked(root, parent, origin):
    # Only the two destinations explicitly selected by the current operator are opened.
    try:
        with store.open_store(parent,root) as engine:
            return refs.digest(engine.binding) == origin["store"] and origin["id"] in engine.revoked
    except ws.WorkspaceError as exc:
        if exc.code != "STORE_NOT_FOUND":
            raise
        return False

def import_package(args, root, parent):
    p = read_input()
    origin = p["origin"]
    project = local.project_binding(root)
    dest = store.destination_identity(parent,Imports.directory_name)
    revoked = p["revoked"] or local_revoked(root,parent,origin)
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
            "bindings":bindings,"revoked":revoked}
    token = refs.digest(plan)
    if args.context_action == "preview-import":
        return {**plan,"confirm":token,"paths":[e["source"]["path"] for e in origin["entries"]],
                "external_authenticity":"UNVERIFIED","message":"Revisá las rutas y el destino. Confirmación · "+token}
    if args.confirm != token:
        raise local.context_error("CONSENT_REQUIRED","Repetí la vista previa en este destino.")
    with store.open_store(parent,root,write=True,create=True,expected=dest,engine_type=Imports) as engine:
        key = import_id(project,engine.binding,p,bindings)
        revoked = revoked or engine.known_revoked(origin)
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
                rows=engine.query(project)
                return {"contexts":rows,"message":"\n".join(r["name"]+" · "+r["id"] for r in rows)}
            if args.context_action == "revoke":
                return engine.revoke(project,args.id)
            package = export(engine,project,args.id)
            if imported and local_revoked(root,parent,package["payload"]["origin"]):
                package = envelope({**package["payload"], "revoked":True})
            validate(package)
            return {"package":package,"message":"Exportá data.package con --json.","external_authenticity":"UNVERIFIED"}
