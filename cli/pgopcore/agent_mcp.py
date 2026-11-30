"""Local stdio MCP transport for the experimental Agent Interface."""
import argparse
from functools import partial
from threading import Event
import anyio
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult, TextContent, Tool

from .agent_session import AgentSession, LIMITS
from .backend_options import add_backend_option
from .structural_index import v2


def object_schema(required, **properties):
    return {"type": "object", "properties": properties, "required": required,
            "additionalProperties": False}


QUALIFIED = {"type": "string", "minLength": 1,
             "description": "Dotted Python identifiers starting with the file module (e.g. pkg.mod.Outer.run)."}
NODE = {"type": "string", "enum": ["ClassDef", "FunctionDef", "AsyncFunctionDef"]}
OFFSET = {"type": "integer", "minimum": 0}
SHORT_ID = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9_.-]+$"}
IMPORT_FIELDS = ["kind", "scope", "module", "level", "name", "alias"]
IMPORT = object_schema(
    IMPORT_FIELDS,
    kind={"type": "string", "enum": ["import"]},
    scope=QUALIFIED,
    module={"type": ["string", "null"],
            "description": "Written dotted module, null for plain import, or empty for relative 'from .'."},
    level={"type": "integer", "minimum": 0, "description": "Number of leading dots. Use 0 for absolute imports."},
    name={"type": "string", "minLength": 1, "description": "Exact written imported name or '*'."},
    alias={"type": ["string", "null"], "description": "Written Python identifier after 'as', or null."},
)
IMPORT["anyOf"] = [
    {"properties": {"level": {"const": 0}, "module": {"type": "null"}}},
    {"properties": {"module": {"type": "string", "minLength": 1}}},
    {"properties": {"level": {"minimum": 1}, "module": {"const": ""}}},
]

VERIFY_INPUT = object_schema(
    ["claims"],
    claims={
        "type": "array",
        "minItems": 1,
        "maxItems": LIMITS["claims"],
        "description": f"Items have unique IDs and use at most {LIMITS['files']} distinct registered paths.",
        "items": object_schema(
            ["id", "path", "claim"],
            id={**SHORT_ID, "description": "Caller-chosen ID unique within this batch."},
            path={"type": "string", "description": "Canonical registered Python path relative to the workspace, e.g. pkg/mod.py."},
            capture_id={**SHORT_ID, "description": "Optional capture pin from a previous result. Omit to query the current capture."},
            claim={"anyOf": [
                object_schema(["kind", "qualified"], kind={"type": "string", "enum": ["symbol"]},
                              qualified=QUALIFIED, node=NODE),
                object_schema(["kind", "qualified"], kind={"type": "string", "enum": ["location"]},
                              qualified=QUALIFIED, node=NODE),
                object_schema(["kind", "qualified", "start", "end"],
                              kind={"type": "string", "enum": ["location"]}, qualified=QUALIFIED,
                              node=NODE,
                              start={**OFFSET, "description": "Start byte of the identifier span, inclusive."},
                              end={**OFFSET, "minimum": 1, "description": "End byte, exclusive and greater than start."}),
                IMPORT,
            ]},
        ),
    },
    profile={"type": "string", "enum": ["compact", "full"], "default": "compact",
             "description": "compact gives preferred_evidence with byte offsets and hashes; join row.path to sources for source sha256. On PARTIAL inspect row.path at read_hint.locations or search locally if empty. Hints are non-exhaustive. full gives the underlying evidence and capture metadata."},
)
VERIFY_INPUT["examples"] = [
    {"claims": [{"id": "s", "path": "pkg/mod.py", "claim": {"kind": "symbol", "qualified": "pkg.mod.run"}}]},
    {"claims": [{"id": "l", "path": "pkg/mod.py",
                 "claim": {"kind": "location", "qualified": "pkg.mod.run", "start": 4, "end": 7}}]},
    {"claims": [{"id": "i", "path": "pkg/mod.py",
                 "claim": {"kind": "import", "scope": "pkg.mod", "module": "helpers",
                           "level": 1, "name": "format_value", "alias": None}}]},
]
VERIFY_TOOL = Tool(
    name="verify_claims",
    description=(
        "Check syntactic Python claims on registered sources. Each item has id, path and a nested claim "
        "object. For symbol or location use kind and qualified. For import use kind, scope, module, "
        "level, name and alias. Location can match an exact identifier span using both byte offsets. "
        "A malformed item gets its own correction without discarding valid items."
    ),
    input_schema=VERIFY_INPUT,
)


def tool_result(result):
    return CallToolResult(is_error="error" in result,
                          content=[TextContent(text=v2.canonical(result).decode("ascii"))])


def make_server(session):

    async def call(op, **kwargs) -> CallToolResult:
        cancelled = Event()
        try:
            result = await anyio.to_thread.run_sync(
                partial(session.run, {"op": op, **kwargs}, cancelled=cancelled),
                abandon_on_cancel=True,
            )
            return tool_result(result)
        finally:
            cancelled.set()

    class AgentMCPServer(MCPServer):
        async def list_tools(self):
            return [VERIFY_TOOL, *await super().list_tools()]

        async def call_tool(self, name, arguments, context=None):
            if name != VERIFY_TOOL.name:
                return await super().call_tool(name, arguments, context)
            if arguments.keys() - VERIFY_INPUT["properties"].keys():
                return tool_result({"error": "INVALID_OPERATION_OR_FIELDS",
                                    "corrections": ["use claims and optional profile at the top level"]})
            # The SDK normally parses JSON-in-strings and validates an entire list at once.
            # Pass raw JSON values through for strict per-item validation and partial results.
            return await call("verify_claims", **arguments)

    server = AgentMCPServer("pgopcore-agent")

    @server.tool(structured_output=False)
    async def get_evidence(receipt_id: str) -> CallToolResult:
        """Retrieve historical evidence using the exact receipt_id returned by verify_claims in this session."""
        return await call("get_evidence", receipt_id=receipt_id)

    @server.tool(structured_output=False)
    async def session_status() -> CallToolResult:
        """Return session identity, usage and operational limits."""
        return await call("session_status")

    @server.tool(structured_output=False)
    async def close_session() -> CallToolResult:
        """Clear this session's receipts and cache. Reconnect for a new session."""
        return await call("close_session")

    return server


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, help="Starting directory of the registered workspace.")
    add_backend_option(parser)
    args = parser.parse_args()
    with AgentSession(args.root, backend=args.backend, sources=args.allow_source) as session:
        make_server(session).run("stdio")


if __name__ == "__main__":
    main()
