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
        if prompt == "Ping":
            yield "Hello "
            yield "from local model."
        else:
            yield "The upload contains a private clinic note [1]."

    async def fake_collect_stream(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "fact-checker" in system.lower():
            return "SUPPORTED"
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
    assert "event: activity" in research_resp.text
    assert "event: working_notes" in research_resp.text
    report_id = reports[0]["id"]
    report_path = f"/api/reports/{report_id}"
    saved = client.get(report_path).json()
    assert saved["sources"][0]["preview"] == "Private clinic note."
    assert saved["stats"]["bytes_cloud"] == 0
    assert saved["stats"]["claims_verified"] == 1
    owner_cookies = dict(client.cookies)
    proof = client.get(report_path + "/proof")
    assert proof.status_code == 200
    assert proof.json()["claim_checks"][0]["status"] == "SUPPORTED"
    assert "markdown" not in proof.json()

    client.cookies.clear()
    client.post("/api/auth/register", json={"username": "different_user", "password": "strongpassword123"}).raise_for_status()
    assert client.get("/api/reports").json() == []
    assert client.get(report_path + "/proof").status_code == 404
    assert client.delete(report_path).status_code == 404
    client.cookies.clear()
    client.cookies.update(owner_cookies)
    assert client.delete(report_path).status_code == 200
    assert client.get(report_path).status_code == 404

    too_many_urls = client.post("/api/research/stream", data={
        "topic": "Check source limit", "urls": "\n".join(f"https://example.org/{i}" for i in range(6))
    })
    assert too_many_urls.status_code == 422

    def fail_audit_write(**_kwargs):
        raise RuntimeError("Simulated audit write failure")

    monkeypatch.setattr(agents, "append_audit_entry", fail_audit_write)
    failed_run = client.post("/api/research/stream", data={"topic": "Review uploaded note", "offline_mode": "true"},
                             files=[("files", ("note.txt", b"Private clinic note.", "text/plain"))])
    assert "event: error" in failed_run.text
    assert "event: done" not in failed_run.text
    assert client.get("/api/reports").json() == []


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
