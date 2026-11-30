"""Bounded JSONL front end for a registered PGOPCore workspace."""
import argparse
import errno
import os
import stat
import json
from pathlib import Path
import sys

from pgopcore.agent_session import AgentSession, LIMITS, bounded_request_frame
from pgopcore.backend_options import add_backend_option
from pgopcore.structural_index import unique_fields

OPS = frozenset(("verify_claims", "get_evidence", "session_status", "close_session"))
FRAME_LIMIT = LIMITS["input_bytes"]


def frame(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"


class MinimalVerifier:
    def __init__(self, root, *, backend="one-shot", sources=None):
        self.session = AgentSession(root, backend=backend, sources=sources)
        self.request_bytes = self.response_bytes = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.session.__exit__(*args)

    def dispatch(self, line, *, cancelled=None):
        self.request_bytes += len(line)
        if len(line) > FRAME_LIMIT:
            response = {"error": "REQUEST_BYTE_LIMIT"}
        elif not line.endswith(b"\n"):
            response = {"error": "INCOMPLETE_FRAME"}
        else:
            try:
                data = json.loads(line.decode("utf-8"), object_pairs_hook=unique_fields)
                if not isinstance(data, dict) or not isinstance(data.get("op"), str) or data["op"] not in OPS:
                    response = {"error": "INVALID_OPERATION_OR_FIELDS"}
                else:
                    response = self.session.run(data, cancelled=cancelled, _wire_size=len(line))
            except (UnicodeError, ValueError, RecursionError):
                response = {"error": "INVALID_REQUEST"}
        output = frame(response)
        if len(output) > LIMITS["output_bytes"]:
            output = frame({"error": "RESPONSE_BYTE_LIMIT", **{k: response[k] for k in ("session_id", "request_id") if k in response}})
        self.response_bytes += len(output)
        return output

    def run(self, request, *, cancelled=None):
        try:
            line = bounded_request_frame(request)
        except (ValueError, TypeError, RecursionError, OverflowError):
            return {"error": "REQUEST_BYTE_LIMIT"}
        return json.loads(self.dispatch(line, cancelled=cancelled))


def serve(root, source, sink, *, backend="one-shot", sources=None):
    with MinimalVerifier(root, backend=backend, sources=sources) as verifier:
        while line := source.readline(FRAME_LIMIT + 1):
            output = verifier.dispatch(line)
            try:
                sink.write(output)
                sink.flush()
            except OSError as exc:
                # Windows CRT can report EINVAL for a write to a disconnected pipe.
                if not isinstance(exc, BrokenPipeError) and not (
                        os.name == "nt" and exc.errno == errno.EINVAL
                        and stat.S_ISFIFO(os.fstat(sink.fileno()).st_mode)):
                    raise
                if sink is sys.stdout.buffer:
                    # Prevent the interpreter from retrying the failed buffered flush at exit.
                    with open(os.devnull, "wb") as discard:
                        os.dup2(discard.fileno(), sink.fileno())
                return
            if len(line) > FRAME_LIMIT or verifier.session.closed:
                return


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("registered_root", type=Path)
    add_backend_option(parser)
    args = parser.parse_args()
    serve(args.registered_root.absolute(), sys.stdin.buffer, sys.stdout.buffer, backend=args.backend, sources=args.allow_source)
