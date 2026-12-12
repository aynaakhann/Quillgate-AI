"""Stream Quillgate AI model replies through Ollama or the approved cloud Writer.

Cloud calls validate the approved prompt digest at this gateway.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from functools import lru_cache
from typing import AsyncIterator, Optional
from urllib.parse import urlparse

import httpx
from openai import APIConnectionError, APITimeoutError, AsyncOpenAI, NotFoundError

from app.config import get_settings

_NON_CHAT_HINTS = ("embed", "moondream", "llava", "whisper")


@dataclass(frozen=True)
class LocalModelStatus:
    """Preflight status and resolved local model tags from Ollama."""

    reachable: bool
    installed_models: list[str] = field(default_factory=list)
    router_model: str = "llama3.2:1b"
    analyst_model: str = "qwen2.5:1.5b"
    writer_model: str = "qwen2.5:1.5b"
    fact_checker_model: str = "gemma3:1b"
    embedding_model: Optional[str] = None
    warnings: list[str] = field(default_factory=list)
    error_message: str = ""


def _ollama_tags_urls(local_base_url: str) -> list[str]:
    parsed = urlparse(local_base_url)
    base_root = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
    urls = [f"{base_root}/api/tags"]
    if parsed.hostname == "localhost":
        port = f":{parsed.port}" if parsed.port else ""
        urls.append(f"{parsed.scheme}://127.0.0.1{port}/api/tags")
    return urls


async def resolve_local_models() -> LocalModelStatus:
    """Verify Ollama is reachable and resolve installed local models with safe fallbacks."""
    settings = get_settings()
    data: Optional[dict] = None
    async with httpx.AsyncClient(timeout=httpx.Timeout(10.0)) as client:
        for tags_url in _ollama_tags_urls(settings.local_base_url):
            try:
                resp = await client.get(tags_url)
                if resp.status_code == 200:
                    data = resp.json()
                    break
            except httpx.HTTPError:
                continue

    if data is None:
        return LocalModelStatus(
            reachable=False,
            router_model=settings.router_model,
            analyst_model=settings.analyst_model,
            writer_model=settings.writer_model,
            fact_checker_model=settings.fact_checker_model,
            error_message=(
                f"Cannot reach local Ollama at {settings.local_base_url}. "
                "Start Ollama (run 'ollama serve' or open the Ollama app) and retry."
            ),
        )

    installed = [
        str(m["name"])
        for m in data.get("models", [])
        if isinstance(m, dict) and m.get("name")
    ]
    chat_models = [
        name
        for name in installed
        if not any(hint in name.lower() for hint in _NON_CHAT_HINTS)
    ]

    if not chat_models:
        return LocalModelStatus(
            reachable=True,
            installed_models=installed,
            router_model=settings.router_model,
            analyst_model=settings.analyst_model,
            writer_model=settings.writer_model,
            fact_checker_model=settings.fact_checker_model,
            error_message=(
                "Ollama is running, but no local chat models are pulled. "
                "Run: ollama pull llama3.2:1b && ollama pull qwen2.5:1.5b && ollama pull gemma3:1b"
            ),
        )

    warnings: list[str] = []
    missing_pulls: list[str] = []
    default_fallback = (
        settings.router_model if settings.router_model in chat_models else chat_models[0]
    )

    def _pick(requested: str) -> str:
        if requested in installed or f"{requested}:latest" in installed:
            return requested
        if requested not in missing_pulls:
            missing_pulls.append(requested)
        return default_fallback

    router_m = _pick(settings.router_model)
    analyst_m = _pick(settings.analyst_model)
    writer_m = _pick(settings.writer_model)
    fc_m = _pick(settings.fact_checker_model)

    if missing_pulls:
        pulls = " ; ".join(f"ollama pull {m}" for m in missing_pulls)
        warnings.append(
            f"Using '{default_fallback}' for missing model(s) ({', '.join(missing_pulls)}). "
            f"For full multi-model accuracy, run: {pulls}"
        )

    embed_models = [name for name in installed if "embed" in name.lower()]
    embed_m = embed_models[0] if embed_models else None

    return LocalModelStatus(
        reachable=True,
        installed_models=installed,
        router_model=router_m,
        analyst_model=analyst_m,
        writer_model=writer_m,
        fact_checker_model=fc_m,
        embedding_model=embed_m,
        warnings=warnings,
    )


@dataclass(frozen=True)
class CloudApproval:
    """Cryptographic proof that the router and user approved this exact cloud payload."""

    approval_id: str
    payload_sha256: str
    router_approved: bool


def payload_digest(system: str, prompt: str) -> str:
    """Compute SHA-256 digest of the exact system+user payload sent to an LLM."""
    combined = f"{system}\n\n{prompt}".encode("utf-8")
    return hashlib.sha256(combined).hexdigest()


@lru_cache(maxsize=4)
def _client(where: str, base_url: str, api_key: str) -> AsyncOpenAI:
    return AsyncOpenAI(
        base_url=base_url,
        api_key=api_key,
        timeout=120.0,
    )


async def embed_texts_local(model: str, texts: list[str]) -> list[list[float]]:
    """Compute local embeddings via Ollama without sending any text to the cloud."""
    if not texts:
        return []
    settings = get_settings()
    client = _client("local", settings.local_base_url, "ollama")
    resp = await client.embeddings.create(model=model, input=texts)
    return [list(item.embedding) for item in resp.data]


async def stream_llm(
    where: str,
    model: str,
    system: str,
    prompt: str,
    temperature: float = 0.3,
    max_tokens: Optional[int] = None,
    cloud_approval: Optional[CloudApproval] = None,
) -> AsyncIterator[str]:
    """Yield text tokens as they arrive. `where` is 'local' or 'cloud'."""
    settings = get_settings()

    if where == "local":
        client = _client("local", settings.local_base_url, "ollama")
    elif where == "cloud":
        if cloud_approval is None or not cloud_approval.router_approved:
            raise PermissionError("Cloud LLM call blocked: missing router approval")
        actual_hash = payload_digest(system, prompt)
        if actual_hash != cloud_approval.payload_sha256:
            raise PermissionError(
                "Cloud LLM call blocked: payload does not match approved SHA-256"
            )
        if not settings.cloud_api_key or settings.cloud_api_key == "your_key_here":
            raise RuntimeError("CLOUD_API_KEY is not configured in .env")
        client = _client("cloud", settings.cloud_base_url, settings.cloud_api_key)
    else:
        raise ValueError(f"Invalid LLM destination: {where}")

    kwargs: dict[str, object] = {
        "model": model,
        "temperature": temperature,
        "stream": True,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": prompt},
        ],
    }
    if max_tokens is not None:
        kwargs["max_tokens"] = max_tokens

    try:
        stream = await client.chat.completions.create(**kwargs)
        async for chunk in stream:
            if chunk.choices and chunk.choices[0].delta and chunk.choices[0].delta.content:
                yield chunk.choices[0].delta.content
    except (APIConnectionError, APITimeoutError) as exc:
        target = settings.local_base_url if where == "local" else settings.cloud_base_url
        raise ConnectionError(
            f"Cannot connect to {where} LLM at {target}. "
            + (
                "Ensure Ollama is running ('ollama serve')."
                if where == "local"
                else "Check CLOUD_BASE_URL and network access."
            )
        ) from exc
    except NotFoundError as exc:
        raise RuntimeError(
            f"Model '{model}' not found on {where} server. "
            + (f"Pull it with: ollama pull {model}" if where == "local" else "Check CLOUD_MODEL.")
        ) from exc


async def collect_stream_text(
    where: str,
    model: str,
    system: str,
    prompt: str,
    temperature: float = 0.1,
    max_tokens: Optional[int] = None,
    cloud_approval: Optional[CloudApproval] = None,
) -> str:
    """Consume a streaming LLM call and return the complete text."""
    parts: list[str] = []
    async for token in stream_llm(
        where=where,
        model=model,
        system=system,
        prompt=prompt,
        temperature=temperature,
        max_tokens=max_tokens,
        cloud_approval=cloud_approval,
    ):
        parts.append(token)
    return "".join(parts)
