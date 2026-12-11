"""HTTP SSE endpoint integration tests and MCP server tool checks."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app import agents, llm, main, mcp_server, redact, router


def test_http_chat_test_and_research_sse_endpoints(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reg = client.post(
        "/api/auth/register",
        json={"username": "sse_tester", "password": "strongpassword123"},
    )
    assert reg.status_code == 201

    async def fake_resolve():
        return llm.LocalModelStatus(
            reachable=True,
            installed_models=["llama3.2:1b", "qwen2.5:1.5b", "gemma3:1b"],
        )

    async def fake_stream_llm(where: str, model: str, system: str, prompt: str, **kwargs):
        yield "Hello "
        yield "from local model [1]."

    async def fake_collect_stream(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "fact-checker" in system.lower():
            return "SUPPORTED\nGrounded in uploaded file."
        return "- [1] Uploaded summary fact."

    monkeypatch.setattr(main, "resolve_local_models", fake_resolve)
    monkeypatch.setattr(agents, "resolve_local_models", fake_resolve)
    monkeypatch.setattr(main, "stream_llm", fake_stream_llm)
    monkeypatch.setattr(agents, "stream_llm", fake_stream_llm)
    monkeypatch.setattr(agents, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(router, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(redact, "collect_stream_text", fake_collect_stream)

    chat_resp = client.post("/api/chat-test", json={"prompt": "Ping"})
    assert chat_resp.status_code == 200
    assert "text/event-stream" in chat_resp.headers["content-type"]
    assert "event: route" in chat_resp.text
    assert "Hello " in chat_resp.text
    assert "event: done" in chat_resp.text

    research_resp = client.post(
        "/api/research/stream",
        data={
            "topic": "Review uploaded note",
            "urls": "",
            "use_cached": "false",
            "offline_mode": "true",
            "allow_cloud": "false",
        },
        files=[("files", ("note.txt", b"Private clinic note.", "text/plain"))],
    )
    assert research_resp.status_code == 200
    assert "event: route" in research_resp.text
    assert "Sensitive" in research_resp.text
    assert "event: claim_check" in research_resp.text
    assert "event: done" in research_resp.text

    reports = client.get("/api/reports").json()
    assert len(reports) == 1
    assert reports[0]["topic"] == "Review uploaded note"


@pytest.mark.asyncio
async def test_mcp_tools_smoke() -> None:
    redacted = await mcp_server.redact_text(
        "Contact bob@example.org at 555-123-4567", use_llm=False
    )
    assert "bob@example.org" not in redacted["redacted_text"]
    assert redacted["placeholder_count"] == 2

    routed = await mcp_server.route_task(
        "Patient SSN 123-45-6789", offline_mode=False, allow_cloud=False
    )
    assert routed["level"] == "Sensitive"
    assert routed["route"] == "local"
