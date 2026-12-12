"""Redact sensitive Writer inputs with regexes and local name detection.

The placeholder map stays in memory for local restoration after writing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Optional

from app.config import get_settings
from app.llm import collect_stream_text

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CNIC_RE = re.compile(r"\b\d{5}-\d{7}-\d\b")
_LABELED_ID_RE = re.compile(
    r"\b(?:ID|MRN|SSN|CNIC|PASSPORT|ACCT|ACCOUNT)[\s:#\-]*[A-Z0-9\-]{4,}\b",
    re.IGNORECASE,
)
_LONG_DIGITS_RE = re.compile(r"\b\d{9,16}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.\-]?)?(?:\(?\d{2,4}\)?[\s.\-])\d{3,4}[\s.\-]?\d{3,4}(?!\w)"
)
_EXISTING_PLACEHOLDER_RE = re.compile(r"^\[(?:EMAIL|PHONE|ID|PERSON)_\d+\]$")


@dataclass
class RedactionResult:
    """Redacted text paired with an in-memory reversible placeholder map."""

    redacted_text: str
    mapping: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        return sum(self.counts.values())


def scan_regex_pii(text: str) -> dict[str, int]:
    """Count regex-detectable PII occurrences without mutating or logging text."""
    counts: dict[str, int] = {}
    emails = _EMAIL_RE.findall(text)
    if emails:
        counts["email"] = len(emails)
    ids = (
        _SSN_RE.findall(text)
        + _CNIC_RE.findall(text)
        + _LABELED_ID_RE.findall(text)
        + _LONG_DIGITS_RE.findall(text)
    )
    if ids:
        counts["id"] = len(ids)
    phones = [m for m in _PHONE_RE.findall(text) if sum(ch.isdigit() for ch in m) >= 7]
    if phones:
        counts["phone"] = len(phones)
    return counts


async def _detect_person_names_local(
    text: str, model_name: Optional[str] = None
) -> list[str]:
    """Use local llama3.2:1b across sliding windows to extract person names."""
    if not text.strip():
        return []
    settings = get_settings()
    active_model = model_name or settings.router_model
    system = (
        "You extract person names from text. Return ONLY a JSON array of exact "
        'person names found in the text, e.g. ["Jane Doe"]. If none, return [].'
    )

    window_size = 2500
    step = 2300
    windows = (
        [text[i : i + window_size] for i in range(0, len(text), step)]
        if len(text) > window_size
        else [text]
    )

    names: list[str] = []
    seen: set[str] = set()
    for snippet in windows:
        try:
            raw = await collect_stream_text(
                where="local",
                model=active_model,
                system=system,
                prompt=snippet,
                temperature=0.0,
                max_tokens=128,
            )
        except Exception:
            continue

        match = re.search(r"\[[\s\S]*?\]", raw)
        if not match:
            continue
        try:
            parsed = json.loads(match.group(0))
        except json.JSONDecodeError:
            continue
        if not isinstance(parsed, list):
            continue

        for item in parsed:
            if not isinstance(item, str):
                continue
            cleaned = item.strip()
            if (
                len(cleaned) < 2
                or _EXISTING_PLACEHOLDER_RE.match(cleaned)
                or cleaned.lower() in seen
            ):
                continue
            if cleaned.lower() in text.lower():
                seen.add(cleaned.lower())
                names.append(cleaned)

    names.sort(key=len, reverse=True)
    return names


async def redact_text(
    text: str,
    use_llm: bool = True,
    model_name: Optional[str] = None,
) -> RedactionResult:
    """Replace emails, IDs, phones, and person names with reversible placeholders."""
    mapping: dict[str, str] = {}
    reverse_lookup: dict[tuple[str, str], str] = {}
    counts: dict[str, int] = {"email": 0, "id": 0, "phone": 0, "person": 0}

    def _register(kind: str, original: str) -> str:
        key = (kind, original)
        if key in reverse_lookup:
            return reverse_lookup[key]
        counts[kind] += 1
        placeholder = f"[{kind.upper()}_{counts[kind]}]"
        reverse_lookup[key] = placeholder
        mapping[placeholder] = original
        return placeholder

    work = text

    work = _EMAIL_RE.sub(lambda m: _register("email", m.group(0)), work)
    for pattern in (_SSN_RE, _CNIC_RE, _LABELED_ID_RE, _LONG_DIGITS_RE):
        work = pattern.sub(lambda m: _register("id", m.group(0)), work)

    def _phone_sub(match: re.Match[str]) -> str:
        val = match.group(0)
        if sum(ch.isdigit() for ch in val) < 7:
            return val
        return _register("phone", val)

    work = _PHONE_RE.sub(_phone_sub, work)

    if use_llm:
        person_names = await _detect_person_names_local(work, model_name=model_name)
        for name in person_names:
            pattern = re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE)
            work = pattern.sub(lambda m: _register("person", m.group(0)), work)

    nonzero_counts = {k: v for k, v in counts.items() if v > 0}
    return RedactionResult(
        redacted_text=work,
        mapping=mapping,
        counts=nonzero_counts,
    )


def restore_text(text: str, mapping: dict[str, str]) -> str:
    """Restore redacted placeholders locally using the in-memory map."""
    if not mapping:
        return text
    restored = text
    for placeholder, original in mapping.items():
        restored = restored.replace(placeholder, original)
    return restored


def verify_no_regex_pii_leaks(redacted_text: str) -> dict[str, int]:
    """Post-redaction verification ensuring no regex-detectable PII remains."""
    return scan_regex_pii(redacted_text)
