"""Tests for collector SSRF guard, redirect checks, size caps, uploads, and offline mode."""

from __future__ import annotations

import httpx
import pytest

from app import collector


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/admin",
        "http://127.0.0.1:8080/secret",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://[::1]/loopback",
        "file:///etc/passwd",
    ],
)
async def test_ssrf_blocks_local_and_metadata_urls(blocked_url: str) -> None:
    with pytest.raises(ValueError):
        await collector.validate_url_ssrf(blocked_url)


@pytest.mark.asyncio
async def test_ssrf_blocks_dns_resolving_to_private_ip() -> None:
    def fake_resolver(host: str, port: int) -> list[str]:
        return ["127.0.0.1"]

    with pytest.raises(ValueError, match="Blocked private/internal IP"):
        await collector.validate_url_ssrf(
            "https://rebind.example.org/data", resolver=fake_resolver
        )


@pytest.mark.asyncio
async def test_ssrf_blocks_redirect_to_loopback() -> None:
    def public_resolver(host: str, port: int) -> list[str]:
        if host == "public.example.org":
            return ["93.184.216.34"]
        return ["127.0.0.1"]

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/robots.txt"):
            return httpx.Response(404)
        return httpx.Response(302, headers={"Location": "http://127.0.0.1/secret"})

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as hc:
        with pytest.raises(ValueError, match="Blocked non-public IP"):
            await collector.collect_url(
                "https://public.example.org/start",
                client=hc,
                resolver=public_resolver,
            )


@pytest.mark.asyncio
async def test_max_size_cap_enforced() -> None:
    def public_resolver(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    big_payload = b"A" * (2 * 1024 * 1024 + 512)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/robots.txt"):
            return httpx.Response(404)
        return httpx.Response(200, content=big_payload)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as hc:
        with pytest.raises(ValueError, match="byte limit"):
            await collector.collect_url(
                "https://public.example.org/huge",
                client=hc,
                resolver=public_resolver,
            )


@pytest.mark.asyncio
async def test_offline_mode_blocks_urls_but_allows_cached_and_uploads() -> None:
    with pytest.raises(PermissionError):
        await collector.collect_url("https://example.org", offline_mode=True)

    cached = collector.load_cached_sources()
    assert len(cached) >= 1
    assert all(src["origin"] == "cached" for src in cached)

    uploaded = collector.extract_upload_text("notes.md", b"# Private\nPatient note.")
    assert uploaded["origin"] == "upload"
    assert "Patient note." in uploaded["text"]


@pytest.mark.asyncio
async def test_rank_chunks_for_topic_finds_research_gap() -> None:
    chunks = [
        collector.SourceChunk(
            id=i,
            title="paper.pdf",
            source_ref="upload://paper.pdf",
            origin="upload",
            text=f"Background section {i} discussing standard network throughput.",
        )
        for i in range(1, 20)
    ]
    chunks[14] = collector.SourceChunk(
        id=15,
        title="paper.pdf",
        source_ref="upload://paper.pdf",
        origin="upload",
        text="Future Work and Research Gap: no existing dataset benchmarks multi-hop edge privacy.",
    )
    selected, method = await collector.rank_chunks_for_topic(
        topic="Find the research gap",
        chunks=chunks,
        top_k=5,
        embed_fn=None,
    )
    assert method == "local BM25"
    assert len(selected) == 5
    assert any("Research Gap" in c.text for c in selected)
    assert [c.id for c in selected] == [1, 2, 3, 4, 5]
