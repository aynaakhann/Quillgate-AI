"""Safe URL collector (SSRF guard, robots.txt, size/time limits), uploads, and cached sources."""

from __future__ import annotations

import asyncio
import io
import ipaddress
import math
import re
import socket
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx
import trafilatura
from pypdf import PdfReader
from pypdf.errors import PyPdfError

from app.config import get_settings

USER_AGENT = "QuillgateAI/1.0 (+local-privacy-research-agent)"
MAX_REDIRECTS = 5
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
CHUNK_SIZE_CHARS = 1200

ResolverFn = Callable[[str, int], list[str]]


@dataclass(frozen=True)
class SourceChunk:
    """Numbered text chunk grounded to a specific origin and citation index."""

    id: int
    title: str
    source_ref: str
    origin: str  # "url" | "upload" | "cached"
    text: str


def _is_forbidden_ip(ip_str: str) -> bool:
    ip = ipaddress.ip_address(ip_str.split("%")[0])
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def _default_resolve_ips(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos if info and info[4]]


async def validate_url_ssrf(
    url: str,
    resolver: Optional[ResolverFn] = None,
) -> str:
    """Validate URL scheme and ensure all resolved IPs are public/routable."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme or 'missing'}")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL is missing a hostname")

    lowered_host = hostname.lower().rstrip(".")
    if lowered_host == "localhost" or lowered_host.endswith(".localhost"):
        raise ValueError("Blocked localhost URL (SSRF protection)")

    try:
        ipaddress.ip_address(lowered_host)
        if _is_forbidden_ip(lowered_host):
            raise ValueError(f"Blocked non-public IP address: {lowered_host}")
        return url
    except ValueError as exc:
        if "Blocked non-public IP" in str(exc):
            raise

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolve_fn = resolver or _default_resolve_ips
    try:
        ips = await asyncio.to_thread(resolve_fn, hostname, port)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {hostname}: {exc}") from exc

    if not ips:
        raise ValueError(f"No IP addresses resolved for {hostname}")

    for ip_str in ips:
        if _is_forbidden_ip(ip_str):
            raise ValueError(f"Blocked private/internal IP {ip_str} for {hostname}")
    return url


async def _safe_http_get(
    url: str,
    max_bytes: int,
    timeout_seconds: float,
    client: Optional[httpx.AsyncClient] = None,
    resolver: Optional[ResolverFn] = None,
    check_robots: bool = False,
) -> tuple[str, int, bytes]:
    """Fetch a URL manually validating every redirect hop against SSRF."""
    current_url = await validate_url_ssrf(url, resolver=resolver)
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        )

    assert client is not None
    try:
        for _ in range(MAX_REDIRECTS + 1):
            if check_robots:
                await _check_robots_txt(current_url, timeout_seconds, client, resolver)
            async with client.stream("GET", current_url, timeout=timeout_seconds) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("location")
                    if not location:
                        raise ValueError("Redirect missing Location header")
                    next_url = urljoin(current_url, location)
                    current_url = await validate_url_ssrf(next_url, resolver=resolver)
                    continue

                content_length = resp.headers.get("content-length")
                if content_length and content_length.isdigit():
                    if int(content_length) > max_bytes:
                        raise ValueError(f"Response exceeds {max_bytes} byte limit")

                buf = bytearray()
                async for chunk in resp.aiter_bytes(chunk_size=16384):
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        raise ValueError(f"Response exceeds {max_bytes} byte limit")
                return current_url, resp.status_code, bytes(buf)

        raise ValueError("Too many redirects")
    finally:
        if owns_client:
            await client.aclose()


async def _check_robots_txt(
    target_url: str,
    timeout_seconds: float,
    client: Optional[httpx.AsyncClient] = None,
    resolver: Optional[ResolverFn] = None,
) -> None:
    """Enforce robots.txt rules fetched via the same SSRF-guarded path."""
    parsed = urlparse(target_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
    try:
        _, status_code, body = await _safe_http_get(
            robots_url,
            max_bytes=512 * 1024,
            timeout_seconds=min(timeout_seconds, 5.0),
            client=client,
            resolver=resolver,
        )
    except httpx.HTTPError as exc:
        raise ValueError(f"Could not verify robots.txt for {parsed.hostname}") from exc

    if status_code in (401, 403):
        raise ValueError("Blocked by robots.txt policy (401/403)")
    if status_code in (404, 410):
        return
    if status_code != 200:
        raise ValueError(f"Could not verify robots.txt for {parsed.hostname} (HTTP {status_code})")

    rp = RobotFileParser()
    rp.parse(body.decode("utf-8", errors="replace").splitlines())
    if not rp.can_fetch(USER_AGENT, target_url):
        raise ValueError(f"Disallowed by robots.txt: {target_url}")


def split_into_chunks(text: str, max_chars: int = CHUNK_SIZE_CHARS) -> list[str]:
    """Split extracted text cleanly into bounded chunks for small local models."""
    cleaned = re.sub(r"\n{3,}", "\n\n", text.strip())
    if not cleaned:
        return []
    paragraphs = [p.strip() for p in cleaned.split("\n\n") if p.strip()]
    chunks: list[str] = []
    current: list[str] = []
    current_len = 0

    for para in paragraphs:
        if len(para) > max_chars:
            if current:
                chunks.append("\n\n".join(current))
                current, current_len = [], 0
            for i in range(0, len(para), max_chars):
                piece = para[i : i + max_chars].strip()
                if piece:
                    chunks.append(piece)
            continue

        added = len(para) + (2 if current else 0)
        if current_len + added > max_chars and current:
            chunks.append("\n\n".join(current))
            current = [para]
            current_len = len(para)
        else:
            current.append(para)
            current_len += added

    if current:
        chunks.append("\n\n".join(current))
    return chunks


def _extract_html_title(html: str, fallback: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip()
        if title:
            return title[:160]
    return fallback


async def collect_url(
    url: str,
    offline_mode: bool = False,
    client: Optional[httpx.AsyncClient] = None,
    resolver: Optional[ResolverFn] = None,
) -> dict[str, Any]:
    """Safely fetch a public web URL and extract main text."""
    if offline_mode:
        raise PermissionError("Offline mode is enabled: live URL collection is disabled")

    settings = get_settings()
    final_url, status_code, body = await _safe_http_get(
        url,
        max_bytes=settings.max_fetch_bytes,
        timeout_seconds=settings.fetch_timeout_seconds,
        client=client,
        resolver=resolver,
        check_robots=True,
    )
    if status_code >= 400:
        raise ValueError(f"HTTP {status_code} while fetching {final_url}")

    html = body.decode("utf-8", errors="replace")
    extracted = trafilatura.extract(
        html,
        include_comments=False,
        include_tables=True,
    )
    if not extracted or not extracted.strip():
        plain = re.sub(r"<[^>]+>", " ", html)
        extracted = re.sub(r"\s+", " ", plain).strip()

    if not extracted:
        raise ValueError(f"No readable text extracted from {final_url}")

    title = _extract_html_title(html, final_url)
    return {
        "title": title,
        "source_ref": final_url,
        "origin": "url",
        "text": extracted,
    }


def extract_upload_text(filename: str, content: bytes) -> dict[str, Any]:
    """Extract text from an uploaded .txt, .md, or .pdf file."""
    if len(content) > MAX_UPLOAD_BYTES:
        raise ValueError(f"Uploaded file {filename} exceeds 5 MB limit")

    safe_name = Path(filename).name
    suffix = Path(safe_name).suffix.lower()
    if suffix in (".txt", ".md"):
        text = content.decode("utf-8", errors="replace").strip()
    elif suffix == ".pdf":
        try:
            reader = PdfReader(io.BytesIO(content))
            pages = [page.extract_text() or "" for page in reader.pages]
        except PyPdfError as exc:
            raise ValueError(f"Could not read PDF '{safe_name}'. Upload an unlocked PDF with extractable text.") from exc
        text = "\n\n".join(p.strip() for p in pages if p.strip()).strip()
    else:
        raise ValueError(f"Unsupported file type '{suffix}' (allowed: .txt, .md, .pdf)")

    if not text:
        raise ValueError(f"Uploaded file '{safe_name}' contained no extractable text")

    return {
        "title": safe_name,
        "source_ref": f"upload://{safe_name}",
        "origin": "upload",
        "text": text,
    }


def load_cached_sources(cached_dir: Optional[Path] = None) -> list[dict[str, Any]]:
    """Load pre-bundled .txt and .md documents from cached-sources/ for offline use."""
    directory = cached_dir or get_settings().cached_sources_dir
    if not directory.exists():
        return []

    items: list[dict[str, Any]] = []
    for path in sorted(directory.iterdir()):
        if not path.is_file() or path.suffix.lower() not in (".txt", ".md"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            continue
        first_line = text.splitlines()[0].lstrip("# ").strip()
        title = first_line[:140] if first_line else path.name
        items.append(
            {
                "title": title,
                "source_ref": f"cached://{path.name}",
                "origin": "cached",
                "text": text,
            }
        )
    return items


def build_numbered_chunks(raw_sources: list[dict[str, Any]]) -> list[SourceChunk]:
    """Split collected sources into sequential 1-indexed SourceChunks."""
    chunks: list[SourceChunk] = []
    idx = 1
    for src in raw_sources:
        pieces = split_into_chunks(str(src.get("text", "")))
        for piece in pieces:
            chunks.append(
                SourceChunk(
                    id=idx,
                    title=str(src.get("title", "Source")),
                    source_ref=str(src.get("source_ref", "")),
                    origin=str(src.get("origin", "cached")),
                    text=piece,
                )
            )
            idx += 1
    return chunks


_TOKEN_RE = re.compile(r"[a-z0-9]{2,}")
_CACHE_QUERY_STOP_WORDS = frozenset(
    "about all an and are as ask at available can could compare describe did do does document documents "
    "explain find for from give how in is it list me of on or outline please question report say says "
    "show source sources summarise summarize summary tell that the their them these this those to using "
    "was what when where which who why will with would you your cached offline".split()
)


def _tokenize(text: str) -> list[str]:
    return _TOKEN_RE.findall(text.lower())


def _bm25_scores(query: str, docs: list[str]) -> list[float]:
    """Lightweight BM25 lexical relevance scores normalized to [0, 1]."""
    q_tokens = _tokenize(query)
    if not q_tokens or not docs:
        return [0.0] * len(docs)

    doc_tokens = [_tokenize(d) for d in docs]
    avg_dl = sum(len(dt) for dt in doc_tokens) / max(len(doc_tokens), 1)
    n_docs = len(docs)
    df: Counter[str] = Counter()
    for dt in doc_tokens:
        df.update(set(dt))

    k1 = 1.5
    b = 0.75
    scores: list[float] = []
    for dt in doc_tokens:
        tf = Counter(dt)
        dl = max(len(dt), 1)
        score = 0.0
        for qt in q_tokens:
            if tf[qt] == 0:
                continue
            idf = math.log(1.0 + (n_docs - df[qt] + 0.5) / (df[qt] + 0.5))
            num = tf[qt] * (k1 + 1.0)
            den = tf[qt] + k1 * (1.0 - b + b * (dl / max(avg_dl, 1.0)))
            score += idf * (num / den)
        scores.append(score)

    max_s = max(scores) if scores else 0.0
    if max_s <= 0:
        return [0.0] * len(docs)
    return [s / max_s for s in scores]


def select_cached_sources(topic: str, sources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep topic-matched cached sources, or all sources for a general overview."""
    terms = sorted(set(_tokenize(topic)) - _CACHE_QUERY_STOP_WORDS)
    if not terms:
        return sources
    texts = [
        f"{source['title']}\n" + "\n".join(
            line for line in source["text"].splitlines() if not line.startswith(("URL:", "Source:"))
        )
        for source in sources
    ]
    scores = _bm25_scores(" ".join(terms), texts)
    return [source for source, score in zip(sources, scores) if score > 0]


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return max(0.0, dot / (na * nb))


async def rank_chunks_for_topic(
    topic: str,
    chunks: list[SourceChunk],
    top_k: int = 12,
    embed_fn: Optional[Callable[[list[str]], Awaitable[list[list[float]]]]] = None,
) -> tuple[list[SourceChunk], str]:
    """Select the top-k topic-relevant chunks using local hybrid BM25 + embeddings."""
    if len(chunks) <= top_k:
        return chunks, "all"

    texts = [c.text for c in chunks]
    lexical = _bm25_scores(topic, texts)
    combined = list(lexical)
    method = "local BM25"

    if embed_fn is not None:
        try:
            vectors = await embed_fn([topic] + texts)
            if len(vectors) == len(texts) + 1:
                q_vec, doc_vecs = vectors[0], vectors[1:]
                semantic = [_cosine_similarity(q_vec, dv) for dv in doc_vecs]
                max_sem = max(semantic) if semantic else 0.0
                if max_sem > 0:
                    semantic = [s / max_sem for s in semantic]
                    combined = [
                        0.65 * sem + 0.35 * lex for sem, lex in zip(semantic, lexical)
                    ]
                    method = "local hybrid (embeddings + BM25)"
        except Exception:
            pass

    ranked_indices = sorted(
        range(len(chunks)), key=lambda i: combined[i], reverse=True
    )[:top_k]
    ranked_indices.sort()

    selected = [
        SourceChunk(
            id=new_id,
            title=chunks[idx].title,
            source_ref=chunks[idx].source_ref,
            origin=chunks[idx].origin,
            text=chunks[idx].text,
        )
        for new_id, idx in enumerate(ranked_indices, start=1)
    ]
    return selected, method
