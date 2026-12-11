"""Multi-agent async SSE research pipeline: Collector, Router, Analyst, Writer, Fact-checker."""

from __future__ import annotations

import asyncio
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Optional

from app.collector import (
    SourceChunk,
    build_numbered_chunks,
    collect_url,
    load_cached_sources,
    rank_chunks_for_topic,
)
from app.config import get_settings
from app.llm import (
    CloudApproval,
    LocalModelStatus,
    collect_stream_text,
    embed_texts_local,
    payload_digest,
    resolve_local_models,
    stream_llm,
)
from app.redact import redact_text, restore_text, verify_no_regex_pii_leaks
from app.router import RouteDecision, route_task
from app.stats import compute_run_stats
from app.storage import append_audit_entry, get_session, save_encrypted_report

HEALTH_NOTE_TEXT = "\n\n> **Disclaimer:** Not medical advice. Review by a human."
_APPROVAL_TIMEOUT_SECONDS = 120.0
_MAX_ANALYST_CHUNKS = 12
_CITATION_RE = re.compile(r"\[(\d+)\]")


@dataclass
class PendingApproval:
    """In-memory synchronization state for a human-in-the-loop cloud approval."""

    run_id: str
    user_id: int
    approval_id: str
    payload_sha256: str
    event: asyncio.Event = field(default_factory=asyncio.Event)
    approved: Optional[bool] = None


_PENDING_APPROVALS: dict[str, PendingApproval] = {}


def resolve_approval(
    run_id: str, user_id: int, approval_id: str, approve: bool
) -> bool:
    """Resolve a waiting cloud approval gate if owned by user_id and matching approval_id."""
    pending = _PENDING_APPROVALS.get(run_id)
    if not pending:
        return False
    if pending.user_id != user_id or pending.approval_id != approval_id:
        return False
    pending.approved = approve
    pending.event.set()
    return True


def _split_sentences(text: str) -> list[str]:
    """Split markdown report into clean sentences for claim verification."""
    cleaned = re.sub(r"^#+\s+.*$", "", text, flags=re.MULTILINE)
    cleaned = re.sub(r"^>\s+.*$", "", cleaned, flags=re.MULTILINE)
    raw_parts = re.split(r"(?<=[.!?])\s+|\n+", cleaned)
    return [p.strip(" -*\t\r\n") for p in raw_parts if p and p.strip(" -*\t\r\n")]


def _is_substantive_uncited_claim(sentence: str) -> bool:
    """Identify substantive prose sentences that omitted a [n] source citation."""
    lowered = sentence.lower()
    if len(sentence) < 35 or len(sentence.split()) < 6:
        return False
    if sentence.endswith((":", "?")):
        return False
    if "not medical advice" in lowered or "disclaimer:" in lowered:
        return False
    if sentence.startswith(("---", "===", "**")):
        return False
    return True


def _parse_fact_check_reply(raw: str) -> tuple[str, str]:
    """Extract SUPPORTED/UNSUPPORTED verdict and one-line reason."""
    stripped = raw.strip()
    upper = stripped.upper()
    if "UNSUPPORTED" in upper:
        status = "UNSUPPORTED"
    elif "SUPPORTED" in upper:
        status = "SUPPORTED"
    else:
        status = "UNSUPPORTED"

    lines = [ln.strip() for ln in stripped.splitlines() if ln.strip()]
    reason = lines[-1] if lines else "No explanation returned"
    reason = re.sub(r"^(?:UNSUPPORTED|SUPPORTED)\s*[:\-–]?\s*", "", reason, flags=re.IGNORECASE)
    return status, (reason[:200] or status)


async def run_research_pipeline(
    user_id: int,
    fernet_key: bytes,
    topic: str,
    urls: list[str],
    uploaded_sources: list[dict[str, Any]],
    use_cached: bool = False,
    offline_mode: bool = False,
    allow_cloud: bool = False,
    run_id: Optional[str] = None,
) -> AsyncIterator[dict[str, Any]]:
    """Run the 5-stage privacy-preserving research pipeline and yield SSE event dicts."""
    settings = get_settings()
    active_run_id = run_id or secrets.token_urlsafe(12)
    bytes_local = 0
    bytes_cloud = 0
    approval_granted = False

    try:
        # 0. Pre-flight local Ollama check & installed model resolution
        model_status: LocalModelStatus = await resolve_local_models()
        if not model_status.reachable or model_status.error_message:
            yield {"event": "error", "data": {"message": model_status.error_message}}
            return
        if model_status.warnings:
            yield {"event": "source_warning", "data": {"warnings": model_status.warnings}}

        # 1. Collector stage (plain code, SSRF-guarded)
        yield {
            "event": "stage",
            "data": {"agent": "collector", "label": "Collecting sources locally"},
        }

        raw_sources: list[dict[str, Any]] = list(uploaded_sources)
        skipped_urls: list[str] = []

        for raw_url in urls:
            cleaned_url = raw_url.strip()
            if not cleaned_url:
                continue
            if offline_mode:
                skipped_urls.append(f"{cleaned_url} (skipped: offline mode)")
                continue
            try:
                collected = await collect_url(cleaned_url, offline_mode=offline_mode)
                raw_sources.append(collected)
            except Exception as exc:
                skipped_urls.append(f"{cleaned_url} ({exc})")

        if use_cached or not raw_sources:
            raw_sources.extend(load_cached_sources())

        if not raw_sources:
            detail = "; ".join(skipped_urls) if skipped_urls else "No readable sources provided"
            yield {"event": "error", "data": {"message": f"Collection failed: {detail}"}}
            return

        chunks: list[SourceChunk] = build_numbered_chunks(raw_sources)
        if not chunks:
            yield {"event": "error", "data": {"message": "Sources yielded no text chunks"}}
            return

        if len(chunks) > _MAX_ANALYST_CHUNKS:
            total_chunks = len(chunks)
            embed_fn = (
                (lambda texts: embed_texts_local(model_status.embedding_model, texts))
                if model_status.embedding_model
                else None
            )
            chunks, retrieval_method = await rank_chunks_for_topic(
                topic=topic,
                chunks=chunks,
                top_k=_MAX_ANALYST_CHUNKS,
                embed_fn=embed_fn,
            )
            skipped_urls.append(
                f"Selected top {_MAX_ANALYST_CHUNKS} relevant chunks (of {total_chunks}) via {retrieval_method}"
            )

        for chunk in chunks:
            yield {
                "event": "source",
                "data": {
                    "id": chunk.id,
                    "title": chunk.title,
                    "source_ref": chunk.source_ref,
                    "origin": chunk.origin,
                    "preview": chunk.text[:180],
                },
            }

        if skipped_urls:
            yield {
                "event": "source_warning",
                "data": {"warnings": skipped_urls},
            }

        # 2. Router stage (regex + local llama3.2:1b)
        yield {
            "event": "stage",
            "data": {"agent": "router", "label": "Classifying sensitivity"},
        }
        decision: RouteDecision = await route_task(
            task_text=topic,
            sources=raw_sources,
            offline_mode=offline_mode,
            allow_cloud=allow_cloud,
            use_llm=True,
            router_model=model_status.router_model,
        )
        bytes_local += len(topic.encode("utf-8"))

        yield {
            "event": "route",
            "data": {
                "run_id": active_run_id,
                "route": decision.route,
                "level": decision.level,
                "reason": decision.reason,
                "triggers": decision.triggers,
                "is_health_topic": decision.is_health_topic,
            },
        }

        # 3. Analyst stage (always local)
        yield {
            "event": "stage",
            "data": {
                "agent": "analyst",
                "label": f"Extracting facts locally ({model_status.analyst_model})",
            },
        }
        analyst_system = (
            "Extract 2-4 concise factual bullet points from the source chunk below. "
            "Include ONLY facts explicitly stated in the chunk. Prefix each bullet with [id]."
        )
        extracted_notes: list[str] = []
        for chunk in chunks:
            analyst_prompt = (
                f"Research topic: {topic}\n"
                f"Chunk [{chunk.id}] ({chunk.title}):\n{chunk.text}"
            )
            bytes_local += len(analyst_system.encode("utf-8")) + len(
                analyst_prompt.encode("utf-8")
            )
            note = await collect_stream_text(
                where="local",
                model=model_status.analyst_model,
                system=analyst_system,
                prompt=analyst_prompt,
                temperature=0.1,
                max_tokens=256,
            )
            bytes_local += len(note.encode("utf-8"))
            extracted_notes.append(f"[{chunk.id}] {chunk.title}:\n{note.strip()}")

        # 4. Prepare Writer prompt + optional redaction + explicit user approval gate
        writer_system = (
            "You are PrivaScout's research writer. Write a clear, concise Markdown report "
            "answering the topic using ONLY the numbered source notes provided below. "
            "Cite every factual claim inline with [n] matching the source number. "
            "Do not invent facts or citations."
        )
        raw_writer_prompt = (
            f"Topic: {topic}\n\n"
            "Verified Source Notes:\n"
            + "\n\n".join(extracted_notes)
        )

        writer_where = "local"
        writer_model = model_status.writer_model
        writer_prompt = raw_writer_prompt
        redaction_map: dict[str, str] = {}
        cloud_approval: Optional[CloudApproval] = None
        final_route = "local"

        if decision.route == "cloud":
            redaction_counts: dict[str, int] = {}
            if decision.requires_redaction:
                redacted = await redact_text(
                    raw_writer_prompt,
                    use_llm=True,
                    model_name=model_status.router_model,
                )
                writer_prompt = redacted.redacted_text
                redaction_map = redacted.mapping
                redaction_counts = dict(redacted.counts)
                remaining_leaks = verify_no_regex_pii_leaks(writer_prompt)
                if remaining_leaks:
                    second_pass = await redact_text(writer_prompt, use_llm=False)
                    writer_prompt = second_pass.redacted_text
                    redaction_map.update(second_pass.mapping)
                    for k, v in second_pass.counts.items():
                        redaction_counts[k] = redaction_counts.get(k, 0) + v

            approval_id = secrets.token_urlsafe(16)
            digest = payload_digest(writer_system, writer_prompt)
            pending = PendingApproval(
                run_id=active_run_id,
                user_id=user_id,
                approval_id=approval_id,
                payload_sha256=digest,
            )
            _PENDING_APPROVALS[active_run_id] = pending

            yield {
                "event": "approval_required",
                "data": {
                    "run_id": active_run_id,
                    "approval_id": approval_id,
                    "level": decision.level,
                    "target_model": settings.cloud_model,
                    "redaction_counts": redaction_counts,
                    "payload_sha256": digest,
                    "payload_preview": f"{writer_system}\n\n{writer_prompt}",
                },
            }

            try:
                await asyncio.wait_for(
                    pending.event.wait(), timeout=_APPROVAL_TIMEOUT_SECONDS
                )
            except asyncio.TimeoutError:
                pending.approved = False

            if pending.approved is True:
                writer_where = "cloud"
                writer_model = settings.cloud_model
                cloud_approval = CloudApproval(
                    approval_id=approval_id,
                    payload_sha256=digest,
                    router_approved=True,
                )
                approval_granted = True
                final_route = "cloud"
            else:
                writer_where = "local"
                writer_model = model_status.writer_model
                writer_prompt = raw_writer_prompt
                redaction_map = {}
                final_route = "local"
                yield {
                    "event": "route",
                    "data": {
                        "run_id": active_run_id,
                        "route": "local",
                        "level": decision.level,
                        "reason": "Cloud approval denied or timed out — running locally",
                        "triggers": decision.triggers,
                        "is_health_topic": decision.is_health_topic,
                    },
                }

        # 5. Writer stage (streamed live token by token)
        yield {
            "event": "stage",
            "data": {
                "agent": "writer",
                "where": writer_where,
                "model": writer_model,
                "label": f"Writing cited report ({writer_where}: {writer_model})",
            },
        }

        if writer_where == "cloud":
            bytes_cloud += len(writer_system.encode("utf-8")) + len(
                writer_prompt.encode("utf-8")
            )
        else:
            bytes_local += len(writer_system.encode("utf-8")) + len(
                writer_prompt.encode("utf-8")
            )

        raw_output_parts: list[str] = []
        pending_bracket_buf = ""

        async for token in stream_llm(
            where=writer_where,
            model=writer_model,
            system=writer_system,
            prompt=writer_prompt,
            temperature=0.2,
            max_tokens=700,
            cloud_approval=cloud_approval,
        ):
            raw_output_parts.append(token)
            if writer_where == "cloud":
                bytes_cloud += len(token.encode("utf-8"))
            else:
                bytes_local += len(token.encode("utf-8"))

            if redaction_map:
                pending_bracket_buf += token
                if "[" in pending_bracket_buf and "]" not in pending_bracket_buf:
                    if len(pending_bracket_buf) < 28:
                        continue
                emitted = restore_text(pending_bracket_buf, redaction_map)
                pending_bracket_buf = ""
                yield {"event": "token", "data": {"text": emitted}}
            else:
                yield {"event": "token", "data": {"text": token}}

        if pending_bracket_buf:
            yield {
                "event": "token",
                "data": {"text": restore_text(pending_bracket_buf, redaction_map)},
            }

        report_markdown = restore_text("".join(raw_output_parts), redaction_map).strip()
        redaction_map.clear()

        if decision.is_health_topic and "Not medical advice" not in report_markdown:
            report_markdown += HEALTH_NOTE_TEXT
            yield {"event": "token", "data": {"text": HEALTH_NOTE_TEXT}}

        # 6. Fact-checker stage (local)
        yield {
            "event": "stage",
            "data": {
                "agent": "fact_checker",
                "label": f"Verifying cited claims ({model_status.fact_checker_model})",
            },
        }

        chunk_by_id = {c.id: c for c in chunks}
        claim_checks: list[dict[str, Any]] = []
        fc_system = (
            "You are a strict fact-checker. Given a source chunk and one claim sentence, "
            "reply with SUPPORTED or UNSUPPORTED on the first line, followed by a one-line reason."
        )

        sentences = _split_sentences(report_markdown)
        claim_idx = 0
        for sentence in sentences:
            cites = [int(m) for m in _CITATION_RE.findall(sentence)]
            valid_cites = list(dict.fromkeys(c for c in cites if c in chunk_by_id))
            if not valid_cites:
                if _is_substantive_uncited_claim(sentence):
                    claim_idx += 1
                    uncited_item = {
                        "index": claim_idx,
                        "sentence": sentence,
                        "citation_id": 0,
                        "status": "UNCITED",
                        "reason": "No [n] source citation attached to this claim",
                    }
                    claim_checks.append(uncited_item)
                    yield {"event": "claim_check", "data": uncited_item}
                continue

            cite_id = valid_cites[0]
            cited_context = "\n\n".join(
                f"Chunk [{cid}]: {chunk_by_id[cid].text}" for cid in valid_cites[:3]
            )
            fc_prompt = f"{cited_context}\n\nClaim: {sentence}"
            bytes_local += len(fc_system.encode("utf-8")) + len(
                fc_prompt.encode("utf-8")
            )
            fc_raw = await collect_stream_text(
                where="local",
                model=model_status.fact_checker_model,
                system=fc_system,
                prompt=fc_prompt,
                temperature=0.0,
                max_tokens=80,
            )
            bytes_local += len(fc_raw.encode("utf-8"))
            verdict, reason = _parse_fact_check_reply(fc_raw)
            claim_idx += 1
            check_item = {
                "index": claim_idx,
                "sentence": sentence,
                "citation_id": cite_id,
                "status": verdict,
                "reason": reason,
            }
            claim_checks.append(check_item)
            yield {"event": "claim_check", "data": check_item}

        supported_count = sum(1 for c in claim_checks if c["status"] == "SUPPORTED")
        unsupported_count = sum(
            1 for c in claim_checks if c["status"] in ("UNSUPPORTED", "UNCITED")
        )

        # 7. Save encrypted report + metadata-only hash-chained audit entry
        with get_session() as db:
            saved = save_encrypted_report(
                session=db,
                user_id=user_id,
                fernet_key=fernet_key,
                route=final_route,
                level=decision.level,
                claims_supported=supported_count,
                claims_unsupported=unsupported_count,
                bytes_local=bytes_local,
                bytes_cloud=bytes_cloud,
                payload={
                    "topic": topic,
                    "markdown": report_markdown,
                    "sources": [
                        {
                            "id": c.id,
                            "title": c.title,
                            "source_ref": c.source_ref,
                            "origin": c.origin,
                        }
                        for c in chunks
                    ],
                    "claim_checks": claim_checks,
                    "is_health_topic": decision.is_health_topic,
                },
            )
            saved_report_id = saved.id
            append_audit_entry(
                session=db,
                user_id=user_id,
                route=final_route,
                bytes_local=bytes_local,
                bytes_cloud=bytes_cloud,
                approval_granted=approval_granted,
            )

        run_stats = compute_run_stats(
            bytes_local=bytes_local,
            bytes_cloud=bytes_cloud,
            claims_supported=supported_count,
            claims_unsupported=unsupported_count,
        )
        yield {"event": "stats", "data": run_stats}
        yield {
            "event": "done",
            "data": {
                "report_id": saved_report_id,
                "route": final_route,
                "is_health_topic": decision.is_health_topic,
            },
        }
    except Exception as exc:
        yield {
            "event": "error",
            "data": {"message": f"Pipeline error ({type(exc).__name__}): {exc}"},
        }
    finally:
        _PENDING_APPROVALS.pop(active_run_id, None)
