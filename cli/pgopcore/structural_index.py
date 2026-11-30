"""Experimental JSON-lines index and claims for an initialized PGOPCore workspace.

Run python -I -m pgopcore.structural_index from a registered NTFS workspace.
Each request reacquires its authorized inputs. The parse cache lasts one session.
"""
import json
import os
import sys
import time
from collections import defaultdict
from contextlib import contextmanager, nullcontext
from pathlib import PurePosixPath

from .source_guard import guard
from . import workspace as ws, workspace_search
from .runtime.candidate import static_ast_v2 as v2
from .structural_claims import EXTRACTOR, verify
from .backend_options import BACKENDS
from .resident import WorkerFailure

FILE_OUTPUT = 2 * 1024 * 1024
INDEX_OUTPUT = 12 * 1024 * 1024
UPDATE_SECONDS = 30
GRAMMAR = [sys.implementation.name, sys.version.split()[0]]
ERRORS = (ValueError, OSError, ws.WorkspaceError)


def module_name(path):
    parts = list(PurePosixPath(path).with_suffix("").parts)
    if len(parts) > 1 and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts) if all(p.isidentifier() for p in parts) else None


def project_facts(report, module, *, check=lambda: None):
    units = {u["id"]:u for u in report["units"]}
    name_bytes_left = FILE_OUTPUT
    def name(unit):
        nonlocal name_bytes_left
        check()
        qualified = module if unit["parent_id"] is None else module + "." + unit["qualified_name"]
        name_bytes_left -= len(qualified)
        if name_bytes_left < 0:
            raise ValueError("FILE_OUTPUT_LIMIT")
        return qualified
    declarations = []
    for d in report["declarations"]:
        parent = units[d["parent_id"]]
        declarations.append({**{k:d[k] for k in ("id","node","parent_id","conditional","identifier_span","declaration_span")},
                             "qualified":name(d), "parent":name(parent),
                             "logical_id":v2.digest(v2.canonical([report["source"]["path"],module,
                                 [(s["node"],s["name"]) for s in d["scope_chain"]],d["node"],d["name"]]))})
    omitted = {u["id"]:{"node":u["node"],"qualified":name(u),"parent_id":u["parent_id"],
                       "status":u["own_status"]} for u in units.values() if u["own_status"] != "COMPLETE"}
    relations = []
    for r in report["relations"]:
        row = {k:v for k,v in r.items() if k not in ("rule_version","scope")}
        row["scope"] = name(units[r["scope_id"]])
        if r["kind"] == "imports" and r["level"] and r["module"] is None:
            row["module"] = ""
        if row.get("to_id") in omitted or row.get("from_id") in omitted:
            row.update(resolution="UNRESOLVED",reason="ENDPOINT_UNIT_INCOMPLETE")
        relations.append(row)
    coverage = dict(report["AST_COVERAGE"])
    # V2 can redact long identifiers. A masked name cannot support a negative lookup.
    if any(u["name"] == "WITHHELD" for u in units.values()) or any(
        r["kind"] == "imports" and (r["module"] == "WITHHELD" or any(
            a["name"] == "WITHHELD" or a["asname"] == "WITHHELD" for a in r["aliases"])) for r in relations):
        coverage["status"] = "WITHHELD_IDENTIFIER"
    return {"module":module, "module_id":next((u["id"] for u in units.values() if u["parent_id"] is None),None),
            "coverage":coverage, "declarations":declarations, "omitted_units":omitted, "relations":relations}


def resolve_imports(files, paths, *, partial_catalog=False):
    """Resolve spelled module paths in the explicitly registered regular-package graph."""
    candidates = defaultdict(list)
    for path in paths:
        candidates[module_name(path)].append(path)
    for path, facts in files.items():
        package = facts["module"].split(".")
        if PurePosixPath(path).name != "__init__.py":
            package.pop()
        for r in facts["relations"]:
            if r["kind"] != "imports":
                continue
            level = r["level"]
            base = package[:len(package)-level+1] if 0 < level <= len(package) else []
            names = ([a["name"] for a in r["aliases"]] if r["module"] is None
                     else [".".join(base + ([r["module"]] if r["module"] else []))])
            targets = []
            for module in names:
                chain = module.split(".")
                state, reason, target = "UNRESOLVED", "MODULE_OUTSIDE_REGISTERED_GRAPH", None
                if level > len(package):
                    reason = "RELATIVE_BEYOND_PACKAGE"
                elif r.get("spelling_differs"):
                    reason = "NORMALIZED_IMPORT_SPELLING"
                elif r["conditional"] or any(a["name"] == "*" for a in r["aliases"]):
                    state, reason = "AMBIGUOUS", "CONDITIONAL_OR_STAR"
                elif any(len(candidates.get(".".join(chain[:i]), [])) > 1 for i in range(1,len(chain)+1)):
                    state, reason = "AMBIGUOUS", "DUPLICATE_MODULE"
                elif partial_catalog:
                    reason = "INCOMPLETE_REGISTRY_SCAN"
                elif len(candidates.get(module, [])) == 1:
                    match = candidates[module][0]
                    parents = ["/".join(chain[:i]) + "/__init__.py" for i in range(1,len(chain))]
                    if level:
                        parents.extend("/".join(package[:i]) + "/__init__.py" for i in range(1,len(package)+1))
                    if all(p in files and files[p]["coverage"]["status"] == "COMPLETE" for p in [match,*parents]):
                        state, reason, target = "RESOLVED_STATIC", "REGISTERED_MODULE_PATH_ONLY", match
                    else:
                        reason = "INCOMPLETE_PACKAGE"
                targets.append({"module":module,"target":target,"resolution":state,"reason":reason})
            r["targets"] = targets
            states = {t["resolution"] for t in targets}
            r["resolution"] = states.pop() if len(states) == 1 else "AMBIGUOUS"
            r["reason"] = "REGISTERED_MODULE_PATHS_ONLY"


class Session:
    def __init__(self, *, start=None, backend="one-shot", sources=None):
        if backend not in BACKENDS:
            raise ValueError("UNKNOWN_BACKEND")
        self.backend = backend
        self.worker = None
        if backend == "resident":
            from .resident import Resident
            self.worker = Resident()
        self.linux = None
        if sources is not None:
            if sys.platform != "linux":
                raise ValueError("SOURCE_GRANTS_REQUIRE_LINUX")
            from .linux_sources import LinuxSources
            self.linux = LinuxSources(start or ".", sources)
        self.losses = 0
        self.cache = {}
        self.authority = None
        self.start = start

    def begin(self):
        if self.worker is not None:
            losses = self.worker.poll()
            if losses != self.losses:
                self.cache.clear()
                self.losses = losses
        return self.losses

    def close(self):
        if self.linux is not None:
            self.linux.close()
        if self.worker is not None:
            self.worker.close()
        self.cache.clear()

    def verify(self, claim, facts, raw, envelope, *, candidates=0):
        try:
            return verify(claim, facts, raw, envelope, candidates=candidates)
        except (KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError):
            if self.worker is not None:
                self.worker.invalid_report()
            raise

    def read_source(self, registry, row):
        if self.linux is not None:
            return self.linux.read(row)
        return workspace_search.capture_file(registry.root, row["path"], row=row)[1]

    @contextmanager
    def registry(self):
        if self.linux is not None:
            from .linux_sources import PROFILE
            self.linux.code.verify()
            self.linux.check_root()
            self.authority = [PROFILE, self.linux.path, list(self.linux.identity)]
            yield self.linux, self.linux.rows
            return
        if not ws.search.code_matches():
            raise ValueError("CODE_CHANGED")
        with ws.discover(start=self.start or ".") as reg:
            authority = [reg.root.path, list(reg.root.ids[-1]), list(reg.journal.ids[-1])]
            if self.authority != authority:
                self.cache.clear()
                if self.start is not None and self.authority is not None:
                    raise ValueError("SESSION_AUTHORITY_CHANGED")
                self.authority = authority
            rows = {r["path"]: r for r in reg.value["rows"]
                    if r["status"] == "REGISTERED" and r["path"].endswith(".py")}
            for expired in self.cache.keys() - rows.keys():
                del self.cache[expired]
            yield reg, rows

    def source(self, registry, row, budgets, stats, *, deadline=None, check=lambda: None):
        path = row["path"]
        module = module_name(path)
        facts = raw = None
        envelope = {"extractor":EXTRACTOR,"grammar":GRAMMAR,"budgets":budgets,
                    "scope":"ONE_REGISTERED_FILE","path":path,"module":module,"sha256":None,
                    "capture_id":None,"observed_at":None, "coverage":{"status":"SOURCE_UNAVAILABLE"}}
        if self.worker is not None:
            envelope["backend"] = self.backend
        try:
            check()
            if not module:
                raise ValueError("UNSUPPORTED_MODULE_PATH")
            if "acquisitions" in stats:
                stats["acquisitions"] += 1
            raw = self.read_source(registry,row)
            if self.linux is not None:
                from .linux_sources import PROFILE
                envelope["platform_profile"] = PROFILE
            else:
                envelope["platform_profile"] = ws.io.profile_name()
            guard(raw,path)
            # capture_file has just compared the digest of these bytes with the row.
            sha = row["sha256"]
            capture = v2.digest(v2.canonical([self.authority,path,row["identity"],row["times"],sha]))
            envelope.update(sha256=sha,capture_id=capture,observed_at=ws.now())
            if len(raw) > budgets["bytes"]:
                raise ValueError("INPUT_BYTE_BUDGET")
            key = v2.digest(v2.canonical([self.authority,path,row["identity"],sha,EXTRACTOR,self.backend,GRAMMAR,
                                          budgets,row["policy"],ws.search.CODE_SHA256,FILE_OUTPUT]))
            entry = self.cache.get(path)
            if entry and entry[0] == key:
                stats["reused"] += 1
                facts = json.loads(entry[1])
            else:
                self.cache.pop(path,None)
                stop = time.monotonic() + budgets["timeout_seconds"]
                if deadline is not None:
                    stop = min(stop, deadline)
                def check_capture():
                    check()
                    if time.monotonic() >= stop:
                        raise WorkerFailure("WORKER_TIMEOUT")
                stats["parsed"] += 1
                slot = nullcontext()
                if os.name == "nt":
                    from ._worker_job import active_slot
                    slot = active_slot(check_capture)
                with slot:
                    if self.worker is None:
                        remaining = stop - time.monotonic()
                        report = v2.analyze_captured(raw,path,sha,budgets=budgets,structural=True,timeout=remaining)
                    else:
                        report = self.worker.analyze(raw,path,sha,budgets,check_capture)
                check()
                projection_check = check_capture if self.worker is not None else check
                try:
                    facts = project_facts(report,module,check=projection_check)
                    encoded = v2.canonical(facts)
                except (KeyError, IndexError, TypeError, AttributeError, RecursionError, OverflowError):
                    if self.worker is not None:
                        self.worker.invalid_report()
                    raise
                projection_check()
                if len(encoded) > FILE_OUTPUT:
                    raise ValueError("FILE_OUTPUT_LIMIT")
                # Only deterministic parser outcomes under this exact budget are reusable.
                if facts["coverage"]["status"] in ("COMPLETE", "PARTIAL", "PARSE_FAILED"):
                    used = sum(len(v[1]) for p,v in self.cache.items() if p != path)
                    if used + len(encoded) <= INDEX_OUTPUT:
                        self.cache[path] = (key,encoded)
            envelope["coverage"] = dict(facts["coverage"])
            if envelope["coverage"]["status"] == "COMPLETE":
                envelope["coverage"]["inspected_span"] = [0,len(raw)]
        except ERRORS as exc:
            self.cache.pop(path,None)
            facts = None
            code = ws.classify(exc)["code"]
            envelope["coverage"] = {"status":code}
        return envelope, facts, raw

    def run(self, request, *, deadline=None, check=lambda: None):
        if not isinstance(request,dict) or request.get("op") not in ("index","claim"):
            raise ValueError("INVALID_OPERATION")
        claim_op = request["op"] == "claim"
        fields = {"op","budgets"} | ({"claim","path","capture_id"} if claim_op else set())
        if set(request)-fields or claim_op and not isinstance(request.get("path"),str):
            raise ValueError("INVALID_REQUEST")
        budgets = v2._budgets(request.get("budgets"))
        stats = {"parsed":0,"reused":0}
        path = request.get("path")
        mode = "PINNED_CAPTURE" if "capture_id" in request else "CURRENT_AT_INDIVIDUAL_READ"
        absent = {"path":path,"module":None,"sha256":None,"capture_id":None,"observed_at":None,"mode":mode,
                  "extractor":EXTRACTOR,"grammar":GRAMMAR,"scope":"ONE_REGISTERED_FILE",
                  "budgets":budgets,"coverage":{"status":"SOURCE_UNAVAILABLE"}}
        try:
            with self.registry() as (reg, rows):
                if claim_op:
                    if path not in rows:
                        return verify(request.get("claim"),None,None,absent)
                    envelope, facts, raw = self.source(reg,rows[path],budgets,stats,deadline=deadline,check=check)
                    envelope["mode"] = mode
                    if mode == "PINNED_CAPTURE" and request["capture_id"] != envelope["capture_id"]:
                        facts = None
                        envelope["coverage"] = {"status":"CAPTURE_MISMATCH"}
                    return self.verify(request.get("claim"),facts,raw,envelope)
                files, captures = {}, {}
                used = 0
                stop = time.monotonic() + UPDATE_SECONDS
                for p,row in rows.items():
                    check()
                    if time.monotonic() >= stop or used >= INDEX_OUTPUT:
                        captures[p] = {"coverage":{"status":"UPDATE_BUDGET"}}
                        continue
                    envelope, facts, _ = self.source(reg,row,budgets,stats,deadline=stop,check=check)
                    captures[p] = envelope
                    if facts is not None:
                        size = len(v2.canonical(facts))
                        if used + size > INDEX_OUTPUT:
                            captures[p]["coverage"] = {"status":"INDEX_OUTPUT_LIMIT"}
                            continue
                        used += size
                        files[p] = facts
                resolve_imports(files,rows,partial_catalog=bool((reg.value["scan"] or {}).get("partial")))
                result = {"scope":"INDIVIDUALLY_REVALIDATED_REGISTERED_PYTHON","registry_revision":reg.revision,
                        "registry_scan":reg.value["scan"],"files":files,"captures":captures,"stats":stats,
                        "cache_bytes":sum(len(v[1]) for v in self.cache.values())}
                # Include import resolution, capture envelopes and the newline in the final bound.
                # Preserve all capture statuses when withholding large per-file projections.
                size = len(v2.canonical(result)) + 1
                if size > INDEX_OUTPUT:
                    for name in reversed(list(files)):
                        size -= len(v2.canonical(files.pop(name)))
                        captures[name]["projection"] = "OMITTED_OUTPUT_LIMIT"
                        size += len('"projection":"OMITTED_OUTPUT_LIMIT",')
                        if size <= INDEX_OUTPUT:
                            break
                    if len(v2.canonical(result)) + 1 > INDEX_OUTPUT:
                        raise ValueError("INDEX_ENVELOPE_LIMIT")
                return result
        except ERRORS as exc:
            self.cache.clear()
            absent["coverage"] = {"status":ws.classify(exc)["code"]}
            if claim_op:
                return verify(request.get("claim"),None,None,absent)
            raise


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("DUPLICATE_FIELD")
    return result


def serve(stream, output, session):
    while line := stream.readline(16385):
        try:
            if len(line) > 16384:
                while not line.endswith(b"\n") and (line := stream.readline(16385)):
                    pass
                raise ValueError("REQUEST_BYTE_LIMIT")
            result = session.run(json.loads(line,object_pairs_hook=unique_fields), _wire_size=len(line))
        except (ValueError, TypeError, RecursionError, OSError, ws.WorkspaceError):
            result = {"error":"INVALID_OR_UNAVAILABLE_REQUEST"}
        output.write(v2.canonical(result) + b"\n")
        output.flush()
        if session.closed:
            break


def main():
    # Keep the historical module as the JSONL entry point.
    import argparse
    from .agent_session import AgentSession
    from .backend_options import add_backend_option
    parser = argparse.ArgumentParser()
    add_backend_option(parser)
    args = parser.parse_args()
    with AgentSession(backend=args.backend, sources=args.allow_source) as session:
        serve(sys.stdin.buffer, sys.stdout.buffer, session)


if __name__ == "__main__":
    main()
