"""Local stdio MCP transport for the experimental Agent Interface."""
import argparse
from functools import partial
from threading import Event
from typing import Any, Literal

import anyio
from mcp.server.mcpserver import MCPServer
from mcp_types import CallToolResult, TextContent

from .agent_session import AgentSession
from .structural_index import v2


def make_server(session):
    server = MCPServer("pgopcore-agent")

    async def call(op, **kwargs) -> CallToolResult:
        cancelled = Event()
        try:
            result = await anyio.to_thread.run_sync(
                partial(session.run, {"op": op, **kwargs}, cancelled=cancelled),
                abandon_on_cancel=True,
            )
            return CallToolResult(is_error="error" in result,
                                  content=[TextContent(text=v2.canonical(result).decode("ascii"))])
        finally:
            cancelled.set()

    @server.tool(structured_output=False)
    async def verify_claims(claims: list[dict[str, Any]], profile: Literal["compact", "full"] = "compact") -> CallToolResult:
        """Check structured Python claims together against registered sources. Return byte spans."""
        return await call("verify_claims", claims=claims, profile=profile)

    @server.tool(structured_output=False)
    async def get_evidence(receipt_id: str) -> CallToolResult:
        """Retrieve historical evidence from this session after rechecking source access."""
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
    args = parser.parse_args()
    with AgentSession(args.root) as session:
        make_server(session).run("stdio")


if __name__ == "__main__":
    main()
