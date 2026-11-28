"""Per-reference observations. All displayed bodies come from a held native read."""
from . import context_local as local, context_local_store as store
from . import workspace as ws, workspace_search as search
from .panel import guarded_project
from .source_guard import guard

PROFILE = "pgop.context-references.v1"
VERIFIED = "CURRENT_VERIFIED"
REVALIDATED = "SOURCE_CHANGED_FRAGMENT_VERIFIED"
CHANGED = "FRAGMENT_CHANGED"
UNAVAILABLE = "SOURCE_UNAVAILABLE"
REVOKED = "REFERENCE_REVOKED"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
HASH_WORK = 16 * 1024 * 1024

def digest(value):
    return store.sha256_bytes(store.canonical_json(value))

def descriptor(entry):
    return {k: entry[k] for k in ("source", "selector", "checked_at", "projection_sha256")}

def locate(raw, saved, witness):
    """Exact byte equality, including overlapping occurrences. Bound work on hash-only imports."""
    selector = saved["selector"]
    start, end = selector["byte_start"], selector["byte_end"]
    length = end - start
    pin = saved["projection_sha256"]
    if witness is None:
        if store.sha256_bytes(raw[start:end]) == pin and len(raw[start:end]) == length:
            witness = raw[start:end]
        else:
            stops = max(0, len(raw) - length + 1)
            if stops * max(64, length) > HASH_WORK:
                return INSUFFICIENT, None
            witness = next((raw[i:i+length] for i in range(stops)
                            if store.sha256_bytes(raw[i:i+length]) == pin), None)
    if witness is None:
        return CHANGED, None
    first = raw.find(witness)
    if first < 0:
        return CHANGED, None
    if raw.find(witness, first + 1) >= 0:
        return INSUFFICIENT, None
    return REVALIDATED, {**selector, "byte_start": first, "byte_end": first + len(witness)}

def observe(root, entry, binding, *, revoked=False, witness=None):
    original = descriptor(entry)
    source = original["source"]
    result = {"path": source["path"], "original": original}
    if revoked:
        return {**result, "state": REVOKED}
    try:
        current, raw, breaks = search.capture_file(root, source["path"])
        guard(raw, source["path"])
    except (ws.io.SafeIOError, OSError, ValueError, ws.WorkspaceError) as exc:
        return {**result, "state": UNAVAILABLE, "reason": local.source_problem(exc).code}
    if binding != current["identity"]:
        return {**result, "state": INSUFFICIENT, "reason": "PHYSICAL_BINDING_MISMATCH"}
    selector = original["selector"]
    if current["sha256"] == source["sha256"]:
        state = VERIFIED
    elif "byte_start" in selector and "byte_end" in selector:
        state, selector = locate(raw, original, witness)
        if selector is None:
            return {**result, "state": state}
    else:
        # Normalized JSON/CSV projections lack an independent original byte span.
        return {**result, "state": INSUFFICIENT, "reason": "NO_ORIGINAL_BYTE_SPAN"}
    try:
        exact, text = local.project_fragment(raw, breaks, source["path"], selector)
    except ws.WorkspaceError:
        return {**result, "state": INSUFFICIENT, "reason": "SELECTOR_UNAVAILABLE"}
    body = text.encode("utf8")
    if len(body) > local.MAX_FRAGMENT_BYTES:
        return {**result, "state": INSUFFICIENT, "reason": "FRAGMENT_LIMIT"}
    if state == VERIFIED and exact != original["selector"]:
        return {**result, "state": INSUFFICIENT, "reason": "SELECTOR_MISMATCH"}
    if store.sha256_bytes(body) != original["projection_sha256"]:
        return {**result, "state": INSUFFICIENT, "reason": "PROJECTION_MISMATCH"}
    return {**result, "state": state, "text": text, "current": {
        "source": current, "selector": exact, "projection_sha256": original["projection_sha256"]}}

def packet(project, parent, key, *, identity=None):
    from .context_transfer import Imports, local_revoked
    local.check_code()
    imported = key.startswith("ref-")
    with guarded_project(project, identity) as (root, _):
        with store.open_store(parent, root, engine_type=Imports if imported else None) as engine:
            record = engine.observation(local.project_binding(root), key)
            if imported:
                entries = record["package"]["origin"]["entries"]
                bindings = record["bindings"]
            else:
                entries = record["entries"]
                bindings = [e["source"]["identity"] for e in entries]
            revoked = key in engine.revoked
            if imported:
                origin = record["package"]["origin"]
                revoked = engine.known_revoked(origin) or local_revoked(root,parent,origin)
            rows = [observe(root, e, binding, revoked=revoked,
                            witness=e["text"].encode("utf8") if not imported else None)
                    for e, binding in zip(entries, bindings, strict=True)]
            root.validate()
            return {"id": key, "name": record["name"], "references": rows,
                    "original_evidence": "IMPORTED_UNAUTHENTICATED" if imported else "LOCAL_JOURNAL",
                    "atomic_multi_source_snapshot": False, "scope": "INDIVIDUAL_READ_INTERVALS"}

def dispatch(args):
    from . import context_transfer as transfer
    if args.context_action == "references":
        return packet(args.project, args.store_parent, args.id)
    return transfer.dispatch(args)
