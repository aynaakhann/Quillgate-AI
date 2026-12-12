"""Summarize estimated model traffic, API cost savings, and claim checks.

Traffic totals include tracked inputs and outputs. HTTP page downloads and protocol overhead are excluded.
"""

from __future__ import annotations

from typing import Any

from sqlmodel import Session, select

from app.storage import Report

# Conservative blended estimate: ~4 bytes/token, ~$1.25 per 1M tokens for typical cloud LLMs.
_BYTES_PER_TOKEN = 4.0
_USD_PER_MILLION_TOKENS = 1.25


def estimate_cost_saved_usd(bytes_local: int) -> float:
    """Estimate cloud API spend avoided by running inference locally."""
    if bytes_local <= 0:
        return 0.0
    approx_tokens = bytes_local / _BYTES_PER_TOKEN
    return round((approx_tokens / 1_000_000.0) * _USD_PER_MILLION_TOKENS, 4)


def compute_run_stats(
    bytes_local: int,
    bytes_cloud: int,
    claims_supported: int,
    claims_unsupported: int,
) -> dict[str, Any]:
    """Compute privacy and verification stats for a single research run."""
    total_bytes = bytes_local + bytes_cloud
    pct_local = round((bytes_local / total_bytes) * 100.0, 1) if total_bytes > 0 else 100.0
    total_claims = claims_supported + claims_unsupported
    groundedness_pct = (
        round((claims_supported / total_claims) * 100.0, 1) if total_claims > 0 else 100.0
    )
    return {
        "bytes_local": bytes_local,
        "bytes_cloud": bytes_cloud,
        "pct_local": pct_local,
        "estimated_cost_saved_usd": estimate_cost_saved_usd(bytes_local),
        "claims_verified": claims_supported,
        "claims_flagged": claims_unsupported,
        "groundedness_pct": groundedness_pct,
    }


def compute_user_dashboard_stats(session: Session, user_id: int) -> dict[str, Any]:
    """Aggregate privacy and verification metrics across all user reports."""
    reports = list(
        session.exec(select(Report).where(Report.user_id == user_id)).all()
    )
    bytes_local = sum(r.bytes_local for r in reports)
    bytes_cloud = sum(r.bytes_cloud for r in reports)
    claims_verified = sum(r.claims_supported for r in reports)
    claims_flagged = sum(r.claims_unsupported for r in reports)
    base = compute_run_stats(
        bytes_local=bytes_local,
        bytes_cloud=bytes_cloud,
        claims_supported=claims_verified,
        claims_unsupported=claims_flagged,
    )
    base["total_reports"] = len(reports)
    return base
