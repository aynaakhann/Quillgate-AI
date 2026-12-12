"""MCP Server (Track 02 stretch): expose collect_url, redact_text, and route_task."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer

from app.collector import collect_url as _collect_url
from app.redact import redact_text as _redact_text
from app.router import route_task as _route_task

mcp = MCPServer("quillgate-ai")


@mcp.tool()
async def collect_url(url: str, offline_mode: bool = False) -> dict[str, Any]:
    """Safely fetch a public URL (SSRF-guarded, robots.txt checked) and extract main text."""
    return await _collect_url(url=url, offline_mode=offline_mode)


@mcp.tool()
async def redact_text(text: str, use_llm: bool = True) -> dict[str, Any]:
    """Redact emails, phone numbers, IDs, and person names into placeholders."""
    result = await _redact_text(text=text, use_llm=use_llm)
    return {
        "redacted_text": result.redacted_text,
        "counts": result.counts,
        "placeholder_count": result.total_redactions,
    }


@mcp.tool()
async def route_task(
    text: str,
    offline_mode: bool = False,
    allow_cloud: bool = False,
) -> dict[str, Any]:
    """Classify task sensitivity and return local vs cloud routing policy."""
    decision = await _route_task(
        task_text=text,
        sources=[],
        offline_mode=offline_mode,
        allow_cloud=allow_cloud,
        use_llm=True,
    )
    return asdict(decision)


if __name__ == "__main__":
    mcp.run()
