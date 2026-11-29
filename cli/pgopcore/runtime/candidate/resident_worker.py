"""Isolated CPython entry point for already acquired bytes. No target imports."""
import gc
import io
from pathlib import Path
import sys

# -I -S omits the script directory. Only the installed extractor directory is trusted.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import resident_protocol as wire
import static_ast_v2 as engine


def answer(metadata, last, source, sink):
    h = wire.header(metadata)
    if set(h) != {"version", "id", "path", "sha", "size", "budgets"} or h["id"] <= last:
        raise ValueError("INVALID_REQUEST")
    budgets = engine._budgets(h["budgets"])
    if h["budgets"] != budgets or type(h["size"]) is not int or not 0 <= h["size"] <= budgets["bytes"]:
        raise ValueError("INVALID_SIZE_OR_BUDGET")
    engine.path_parts(h["path"])
    raw = wire.receive(source, budgets["bytes"], expected=h["size"])
    if engine.digest(raw) != h["sha"]:
        raise ValueError("CAPTURE_DIGEST")
    report = engine._analyze(raw, h["path"], h["sha"], budgets, structural=True)
    if report["status"] == "RESOURCE_ERROR":
        raise ValueError("WORKER_RESOURCE_ERROR")
    with io.BytesIO() as pages:
        engine._write_transport(report, budgets, min(wire.TRANSPORT_BYTES, budgets["output_bytes"]), stream=pages)
        reply = {"id": h["id"], "version": 1, "sha": h["sha"], "size": pages.tell()}
        wire.send(sink, engine.canonical(reply))
        wire.send(sink, pages.getbuffer())
        sink.flush()
    return h["id"]


def serve(source, sink):
    last = 0
    while (metadata := wire.receive(source, wire.HEADER_BYTES, eof=True)) is not None:
        last = answer(metadata, last, source, sink)
        # The extractor creates closures/AST cycles. Release them before idling.
        gc.collect()


if __name__ == "__main__":
    try:
        serve(sys.stdin.buffer, sys.stdout.buffer)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, MemoryError):
        sys.exit(2)
