"""Tests for PII redaction/restoration and all privacy router branches."""

from __future__ import annotations

import pytest

from app import redact, router


@pytest.mark.asyncio
async def test_redact_and_restore_regex_and_llm_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect(*args, **kwargs) -> str:
        return '["Dr. Sarah Khan"]'

    monkeypatch.setattr(redact, "collect_stream_text", fake_collect)

    sample = (
        "Patient Dr. Sarah Khan (email: sarah.khan@example.org, "
        "phone: +1-555-234-5678, SSN 123-45-6789) was seen today."
    )
    res = await redact.redact_text(sample, use_llm=True)

    assert "sarah.khan@example.org" not in res.redacted_text
    assert "+1-555-234-5678" not in res.redacted_text
    assert "123-45-6789" not in res.redacted_text
    assert "Dr. Sarah Khan" not in res.redacted_text
    assert "[EMAIL_1]" in res.redacted_text
    assert "[PHONE_1]" in res.redacted_text
    assert "[ID_1]" in res.redacted_text
    assert "[PERSON_1]" in res.redacted_text
    assert res.counts == {"email": 1, "phone": 1, "id": 1, "person": 1}

    restored = redact.restore_text(res.redacted_text, res.mapping)
    assert restored == sample
    assert redact.verify_no_regex_pii_leaks(res.redacted_text) == {}


@pytest.mark.asyncio
async def test_redact_sliding_window_beyond_3500_chars(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fake_collect(where: str, model: str, system: str, prompt: str, **kwargs) -> str:
        if "Bilal Qureshi" in prompt:
            return '["Bilal Qureshi"]'
        return "[]"

    monkeypatch.setattr(redact, "collect_stream_text", fake_collect)
    long_text = ("Routine status update. " * 200) + "Reviewed by Bilal Qureshi."
    assert len(long_text) > 3500

    res = await redact.redact_text(long_text, use_llm=True)
    assert "Bilal Qureshi" not in res.redacted_text
    assert "[PERSON_1]" in res.redacted_text


@pytest.mark.asyncio
async def test_health_detection_avoids_single_keyword_false_positive() -> None:
    tech_sources = [
        {
            "title": "futureinternet.pdf",
            "source_ref": "upload://futureinternet.pdf",
            "origin": "upload",
            "text": "Distributed IoT architecture improves system health monitoring in smart cities.",
        }
    ]
    decision = await router.route_task(
        task_text="Find the research gap in this IoT paper",
        sources=tech_sources,
        offline_mode=False,
        allow_cloud=False,
        use_llm=False,
    )
    assert decision.is_health_topic is False


@pytest.mark.asyncio
async def test_router_all_policy_branches() -> None:
    public_sources = [
        {
            "title": "Public Brief",
            "source_ref": "https://example.org/brief",
            "origin": "url",
            "text": "Solar panel efficiency increased in 2026.",
        }
    ]

    # 1. Public + default (local)
    d1 = await router.route_task(
        task_text="Summarize solar panel efficiency",
        sources=public_sources,
        offline_mode=False,
        allow_cloud=False,
        use_llm=False,
    )
    assert d1.level == "Public"
    assert d1.route == "local"
    assert not d1.requires_approval

    # 2. Public + cloud opt-in
    d2 = await router.route_task(
        task_text="Summarize solar panel efficiency",
        sources=public_sources,
        offline_mode=False,
        allow_cloud=True,
        use_llm=False,
    )
    assert d2.level == "Public"
    assert d2.route == "cloud"
    assert not d2.requires_redaction
    assert d2.requires_approval

    # 3. Sensitive (uploaded document) + local only
    upload_sources = [
        {
            "title": "notes.txt",
            "source_ref": "upload://notes.txt",
            "origin": "upload",
            "text": "Patient blood pressure log for john@example.com.",
        }
    ]
    d3 = await router.route_task(
        task_text="Summarize patient hypertension note",
        sources=upload_sources,
        offline_mode=False,
        allow_cloud=False,
        use_llm=False,
    )
    assert d3.level == "Sensitive"
    assert d3.route == "local"
    assert d3.is_health_topic is True
    assert not d3.requires_approval

    # 4. Sensitive + cloud opt-in -> redact + approval required
    d4 = await router.route_task(
        task_text="Summarize patient hypertension note",
        sources=upload_sources,
        offline_mode=False,
        allow_cloud=True,
        use_llm=False,
    )
    assert d4.level == "Sensitive"
    assert d4.route == "cloud"
    assert d4.requires_redaction is True
    assert d4.requires_approval is True

    # 5. Offline mode overrides cloud opt-in
    d5 = await router.route_task(
        task_text="Summarize patient hypertension note",
        sources=upload_sources,
        offline_mode=True,
        allow_cloud=True,
        use_llm=False,
    )
    assert d5.route == "local"
    assert not d5.requires_approval
