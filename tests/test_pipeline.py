"""Tests for cloud approval chokepoint and end-to-end SSE multi-agent pipeline."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from app import agents, llm, redact, router
from app.collector import SourceChunk
from app.storage import get_session, list_user_reports, verify_audit_chain


def test_citations_remain_attached_on_either_side_of_sentence_punctuation() -> None:
    report = "Sample A is 78 years old. [1] Sample B is 59 years old [2]."
    assert agents._split_sentences(report) == [
        "Sample A is 78 years old. [1]", "Sample B is 59 years old [2]."
    ]
    assert agents._parse_fact_check_reply("SUPPORTED\nThe source does not list unsupported claims.")[0] == "SUPPORTED"
    assert agents._parse_fact_check_reply("I cannot tell.\nSUPPORTED")[0] == "UNVERIFIED"
    assert agents._parse_fact_check_reply("SUPPORTED") == ("SUPPORTED", "")


def test_verifier_uses_relevant_passages_from_the_cited_sources() -> None:
    sources = {1: "The archive is closed.", 2: "# Library access\n\nPublic access to the library is free."}
    assert agents._select_cited_passages("Library access is available to everyone.", sources) == [
        (2, "Public access to the library is free.")
    ]
    assert agents._select_cited_passages("Pine trees grow slowly.", sources) == []


def test_uncited_report_can_use_exact_excerpts_from_wrapped_pdf_text() -> None:
    chunk = SourceChunk(
        id=1, title="Privacy policy", origin="upload", source_ref="upload://policy.pdf",
        text="Sensitive data with cloud opt-in\nShow the exact redacted payload in an approval dialog\nSend only after the user approves",
    )
    excerpts = agents._source_excerpts("What approval is required for sensitive cloud data?", [chunk])
    assert "Show the exact redacted payload" in excerpts
    assert "[1]" in excerpts


def test_uncited_draft_can_find_exact_evidence_for_a_paraphrased_topic() -> None:
    chunk = SourceChunk(
        id=1, title="Local model notes", origin="cached", source_ref="cached://local.md",
        text="# Local model notes\nURL: https://example.org/local\n\n"
             "Running local language models keeps sensitive text off third-party inference APIs.",
    )
    draft = "Keeping research data local helps keep sensitive text off third-party inference APIs."
    excerpts = agents._source_excerpts("What does the source say about keeping research data local?", [chunk], draft)
    assert excerpts == "- Running local language models keeps sensitive text off third-party inference APIs [1]."


@pytest.mark.asyncio
async def test_cloud_chokepoint_rejects_unapproved_calls() -> None:
    with pytest.raises(PermissionError):
        async for _ in llm.stream_llm(
            where="cloud",
            model="test-model",
            system="sys",
            prompt="hello",
            cloud_approval=None,
        ):
            pass

    bad_approval = llm.CloudApproval(
        approval_id="id1",
        payload_sha256="0" * 64,
        router_approved=True,
    )
    with pytest.raises(PermissionError, match="SHA-256"):
        async for _ in llm.stream_llm(
            where="cloud",
            model="test-model",
            system="sys",
            prompt="hello",
            cloud_approval=bad_approval,
        ):
            pass


@pytest.mark.asyncio
async def test_pipeline_local_health_with_fact_check_and_encryption(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.storage import User, derive_fernet_key, generate_kdf_salt

    salt = generate_kdf_salt()
    fernet_key = derive_fernet_key("pw123456", salt)
    with get_session(isolated_env) as db:
        u = User(username="pipe_user", password_hash="x", kdf_salt=salt)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id

    async def fake_collect_stream(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "fact-checker" in system.lower():
            if "instant hypertension" in prompt.lower():
                return "UNSUPPORTED\nNot present in chunk."
            return "SUPPORTED"
        return "- [1] Regular screening lowers blood pressure."

    async def fake_stream_llm(where: str, model: str, system: str, prompt: str, **kwargs):
        assert where == "local"
        yield "Regular blood pressure screening helps early detection [1]. "
        yield "Blood pressure checks cause instant hypertension [1]. "
        yield "Weather instruments record temperatures accurately [1]. "
        yield "This long uncited sentence claims a major outcome without citing any source."

    async def fake_resolve():
        return llm.LocalModelStatus(
            reachable=True,
            installed_models=["llama3.2:1b", "qwen2.5:1.5b", "gemma3:1b"],
        )

    monkeypatch.setattr(agents, "resolve_local_models", fake_resolve)
    monkeypatch.setattr(agents, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(agents, "stream_llm", fake_stream_llm)
    monkeypatch.setattr(router, "collect_stream_text", fake_collect_stream)

    events = []
    async for evt in agents.run_research_pipeline(
        user_id=uid,
        fernet_key=fernet_key,
        topic="Hypertension screening",
        urls=[],
        uploaded_sources=[{
            "title": "Sample note", "source_ref": "upload://sample.txt", "origin": "upload",
            "text": "Routine blood pressure checks help clinicians detect hypertension early.",
        }],
        use_cached=False,
        offline_mode=True,
        allow_cloud=False,
    ):
        events.append(evt)

    names = [e["event"] for e in events]
    assert "route" in names
    assert "source" in names
    assert "token" in names
    assert "claim_check" in names
    assert "stats" in names
    assert "done" in names
    assert "approval_required" not in names

    tokens = "".join(e["data"]["text"] for e in events if e["event"] == "token")
    assert "Not medical advice. Review by a human." in tokens

    checks = [e["data"] for e in events if e["event"] == "claim_check"]
    assert any(c["status"] == "SUPPORTED" for c in checks)
    assert checks[0]["reason"] == "[1] Routine blood pressure checks help clinicians detect hypertension early."
    assert any(c["status"] == "UNSUPPORTED" for c in checks)
    assert any(c["status"] == "UNCITED" for c in checks)
    assert any(c["status"] == "UNVERIFIED" for c in checks)

    stats_evt = next(e["data"] for e in events if e["event"] == "stats")
    assert "groundedness_pct" in stats_evt

    with get_session(isolated_env) as db:
        reps = list_user_reports(db, uid, fernet_key)
        assert len(reps) == 1
        valid, count = verify_audit_chain(db, uid)
        assert valid is True
        assert count == 1


@pytest.mark.asyncio
async def test_pipeline_sensitive_cloud_approval_and_local_restore(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.storage import User, derive_fernet_key, generate_kdf_salt

    salt = generate_kdf_salt()
    fernet_key = derive_fernet_key("pw123456", salt)
    with get_session(isolated_env) as db:
        u = User(username="cloud_user", password_hash="x", kdf_salt=salt)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id

    cloud_seen_prompts: list[str] = []

    async def fake_collect_stream(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "extract person names" in system.lower():
            return '["Alice Mercer"]'
        if "fact-checker" in system.lower():
            return "SUPPORTED\nMatches uploaded note."
        return "- [1] Alice Mercer (alice@secret.org) completed testing."

    async def fake_stream_llm(where: str, model: str, system: str, prompt: str, cloud_approval=None, **kwargs):
        if where == "cloud":
            assert cloud_approval is not None
            assert cloud_approval.router_approved is True
            cloud_seen_prompts.append(prompt)
            yield "Report for [PERSON_1] at [EMAIL_1] [1]."
        else:
            yield "Local fallback."

    async def fake_resolve():
        return llm.LocalModelStatus(
            reachable=True,
            installed_models=["llama3.2:1b", "qwen2.5:1.5b", "gemma3:1b"],
        )

    monkeypatch.setattr(agents, "resolve_local_models", fake_resolve)
    monkeypatch.setattr(agents, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(redact, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(router, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(agents, "stream_llm", fake_stream_llm)

    events = []

    async def _drive():
        async for evt in agents.run_research_pipeline(
            user_id=uid,
            fernet_key=fernet_key,
            topic="Summarize Alice Mercer note",
            urls=[],
            uploaded_sources=[
                {
                    "title": "note.txt",
                    "source_ref": "upload://note.txt",
                    "origin": "upload",
                    "text": "Alice Mercer email alice@secret.org completed testing.",
                }
            ],
            use_cached=False,
            offline_mode=False,
            allow_cloud=True,
            run_id="run-approval-1",
        ):
            events.append(evt)
            if evt["event"] == "approval_required":
                # Verify raw PII is NOT in the payload preview sent for approval
                preview = evt["data"]["payload_preview"]
                assert "alice@secret.org" not in preview
                assert "Alice Mercer" not in preview
                assert "[EMAIL_1]" in preview
                assert "[PERSON_1]" in preview
                ok = agents.resolve_approval(
                    run_id="run-approval-1",
                    user_id=uid,
                    approval_id=evt["data"]["approval_id"],
                    approve=True,
                )
                assert ok is True

    await asyncio.wait_for(_drive(), timeout=5.0)

    assert len(cloud_seen_prompts) == 1
    assert "alice@secret.org" not in cloud_seen_prompts[0]
    assert "Alice Mercer" not in cloud_seen_prompts[0]

    names = [e["event"] for e in events]
    assert "done" in names

    streamed_text = "".join(e["data"]["text"] for e in events if e["event"] == "token")
    assert "Alice Mercer" in streamed_text
    assert "alice@secret.org" in streamed_text


@pytest.mark.asyncio
async def test_pipeline_denied_cloud_falls_back_to_local(
    isolated_env: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.storage import User, derive_fernet_key, generate_kdf_salt

    salt = generate_kdf_salt()
    fernet_key = derive_fernet_key("pw123456", salt)
    with get_session(isolated_env) as db:
        u = User(username="deny_user", password_hash="x", kdf_salt=salt)
        db.add(u)
        db.commit()
        db.refresh(u)
        uid = u.id

    called_where: list[str] = []

    async def fake_collect_stream(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "extract person names" in system.lower():
            return "[]"
        if "fact-checker" in system.lower():
            return "SUPPORTED\nConfirmed."
        return "- [1] Local note."

    async def fake_stream_llm(where: str, model: str, system: str, prompt: str, **kwargs):
        called_where.append(where)
        yield "Local fallback report [1]."

    async def fake_resolve():
        return llm.LocalModelStatus(
            reachable=True,
            installed_models=["llama3.2:1b", "qwen2.5:1.5b", "gemma3:1b"],
        )

    monkeypatch.setattr(agents, "resolve_local_models", fake_resolve)
    monkeypatch.setattr(agents, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(redact, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(router, "collect_stream_text", fake_collect_stream)
    monkeypatch.setattr(agents, "stream_llm", fake_stream_llm)

    events = []
    async for evt in agents.run_research_pipeline(
        user_id=uid,
        fernet_key=fernet_key,
        topic="Summarize note",
        urls=[],
        uploaded_sources=[
            {
                "title": "note.txt",
                "source_ref": "upload://note.txt",
                "origin": "upload",
                "text": "Private phone 555-234-5678.",
            }
        ],
        use_cached=False,
        offline_mode=False,
        allow_cloud=True,
        run_id="run-deny-1",
    ):
        events.append(evt)
        if evt["event"] == "approval_required":
            agents.resolve_approval(
                run_id="run-deny-1",
                user_id=uid,
                approval_id=evt["data"]["approval_id"],
                approve=False,
            )

    assert called_where == ["local"]
    assert "done" in [e["event"] for e in events]


@pytest.mark.asyncio
async def test_resolve_local_models_fallback_and_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    class DummyResp:
        status_code = 200

        def json(self):
            return {
                "models": [
                    {"name": "nomic-embed-text:latest"},
                    {"name": "llama3.2:1b"},
                ]
            }

    class FakeClientReachable:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, url: str):
            return DummyResp()

    monkeypatch.setattr(llm.httpx, "AsyncClient", FakeClientReachable)
    status = await llm.resolve_local_models()
    assert status.reachable is True
    assert status.analyst_model == "llama3.2:1b"
    assert status.writer_model == "llama3.2:1b"
    assert status.fact_checker_model == "llama3.2:1b"
    assert len(status.warnings) == 1

    class FakeClientDown(FakeClientReachable):
        async def get(self, url: str):
            raise httpx.ConnectError("refused")

    monkeypatch.setattr(llm.httpx, "AsyncClient", FakeClientDown)
    down = await llm.resolve_local_models()
    assert down.reachable is False
    assert "Start Ollama" in down.error_message
