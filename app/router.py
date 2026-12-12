"""Privacy router: sensitivity classification and local-vs-cloud routing policy."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from app.config import get_settings
from app.llm import collect_stream_text
from app.redact import scan_regex_pii

_SENSITIVE_KEYWORDS = (
    "patient",
    "medical record",
    "health record",
    "diagnosis",
    "prescription",
    "mrn",
    "ssn",
    "social security",
    "cnic",
    "passport",
    "confidential",
    "private",
    "salary",
    "bank account",
    "credit card",
    "date of birth",
    "dob",
)

_HEALTH_KEYWORDS = (
    "health",
    "hypertension",
    "blood pressure",
    "diabetes",
    "medical",
    "clinical",
    "symptom",
    "treatment",
    "medication",
    "vaccine",
    "disease",
    "patient",
    "diagnosis",
    "cardiology",
    "nutrition",
)


@dataclass(frozen=True)
class RouteDecision:
    """Result of privacy sensitivity classification and routing policy."""

    route: str  # "local" or "cloud"
    level: str  # "Public" or "Sensitive"
    reason: str
    requires_redaction: bool
    requires_approval: bool
    is_health_topic: bool
    triggers: list[str] = field(default_factory=list)


def _detect_health_topic(task_text: str, sources: list[dict[str, Any]]) -> bool:
    task_lower = task_text.lower()
    if any(kw in task_lower for kw in _HEALTH_KEYWORDS):
        return True
    user_sources = [s for s in sources if s.get("origin") in ("url", "upload")]
    scope_sources = user_sources if user_sources else sources
    combined_lower = "\n".join(str(s.get("text", "")) for s in scope_sources).lower()
    distinct_hits = sum(1 for kw in _HEALTH_KEYWORDS if kw in combined_lower)
    return distinct_hits >= 2


async def _llm_sensitivity_check(
    task_text: str,
    source_preview: str,
    model_name: Optional[str] = None,
) -> tuple[bool, bool, str]:
    """Run local llama3.2:1b to check for PII/private data or health context."""
    settings = get_settings()
    active_model = model_name or settings.router_model
    system = (
        "Classify whether the user task or source preview contains sensitive personal "
        "data (names, health records, IDs, private contacts) and whether it is a health "
        'topic. Reply ONLY as JSON: {"sensitive": false, "health": false, "reason": "short"}.'
    )
    prompt = f"Task: {task_text[:500]}\nPreview: {source_preview[:800]}"
    try:
        raw = await collect_stream_text(
            where="local",
            model=active_model,
            system=system,
            prompt=prompt,
            temperature=0.0,
            max_tokens=128,
        )
        match = re.search(r"\{[\s\S]*?\}", raw)
        if not match:
            return False, False, ""
        data = json.loads(match.group(0))
        return (
            bool(data.get("sensitive", False)),
            bool(data.get("health", False)),
            str(data.get("reason", ""))[:120],
        )
    except Exception:
        return False, False, ""


async def route_task(
    task_text: str,
    sources: list[dict[str, Any]],
    offline_mode: bool = False,
    allow_cloud: bool = False,
    use_llm: bool = True,
    router_model: Optional[str] = None,
    allow_public_cloud: Optional[bool] = None,
    allow_sensitive_cloud: Optional[bool] = None,
) -> RouteDecision:
    """Classify task + sources and decide local vs cloud execution policy."""
    triggers: list[str] = []

    has_upload = any(src.get("origin") == "upload" for src in sources)
    if has_upload:
        triggers.append("uploaded document")

    combined_texts = [task_text] + [str(src.get("text", "")) for src in sources]
    combined = "\n".join(combined_texts)

    pii_counts = scan_regex_pii(combined)
    for kind, count in pii_counts.items():
        triggers.append(f"{count} {kind}(s) detected")

    lowered = combined.lower()
    if any(kw in lowered for kw in _SENSITIVE_KEYWORDS):
        triggers.append("sensitive/private keywords")

    is_health = _detect_health_topic(task_text, sources)

    if use_llm:
        preview = "\n".join(str(src.get("text", ""))[:300] for src in sources[:3])
        llm_sensitive, llm_health, llm_reason = await _llm_sensitivity_check(
            task_text, preview, model_name=router_model
        )
        if llm_sensitive and "local model flagged sensitive content" not in triggers:
            triggers.append(
                f"local model: {llm_reason}" if llm_reason else "local model flagged sensitive content"
            )
        is_health = is_health or llm_health

    level = "Sensitive" if triggers else "Public"
    permission = allow_sensitive_cloud if level == "Sensitive" else allow_public_cloud
    if permission is not None:
        allow_cloud = permission

    if offline_mode:
        return RouteDecision(
            route="local",
            level=level,
            reason="Offline mode enabled — cloud and live scraping disabled",
            requires_redaction=False,
            requires_approval=False,
            is_health_topic=is_health,
            triggers=triggers,
        )

    if level == "Sensitive" and not allow_cloud:
        reason_detail = ", ".join(triggers)
        return RouteDecision(
            route="local",
            level="Sensitive",
            reason=f"Sensitive data stays local ({reason_detail})",
            requires_redaction=False,
            requires_approval=False,
            is_health_topic=is_health,
            triggers=triggers,
        )

    if level == "Sensitive" and allow_cloud:
        reason_detail = ", ".join(triggers)
        return RouteDecision(
            route="cloud",
            level="Sensitive",
            reason=f"Sensitive + cloud opt-in ({reason_detail}): redacting PII before approval",
            requires_redaction=True,
            requires_approval=True,
            is_health_topic=is_health,
            triggers=triggers,
        )

    if allow_cloud:
        return RouteDecision(
            route="cloud",
            level="Public",
            reason="Public topic & sources; cloud quality enabled (approval required)",
            requires_redaction=False,
            requires_approval=True,
            is_health_topic=is_health,
            triggers=[],
        )

    return RouteDecision(
        route="local",
        level="Public",
        reason="Public topic & sources; local-first default",
        requires_redaction=False,
        requires_approval=False,
        is_health_topic=is_health,
        triggers=[],
    )
