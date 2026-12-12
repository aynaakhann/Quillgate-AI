"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env", override=False)

_FALLBACK_JWT_SECRET = secrets.token_urlsafe(48)


@dataclass(frozen=True)
class Settings:
    """Typed runtime settings for Quillgate AI."""

    local_base_url: str
    cloud_base_url: str
    cloud_api_key: str
    cloud_model: str
    router_model: str
    analyst_model: str
    writer_model: str
    fact_checker_model: str
    jwt_secret: str
    jwt_algorithm: str
    session_ttl_seconds: int
    cookie_name: str
    force_secure_cookie: bool
    enable_legacy_local_session: bool
    db_path: Path
    cached_sources_dir: Path
    max_fetch_bytes: int
    fetch_timeout_seconds: float


def get_settings() -> Settings:
    """Build settings from the current environment."""
    return Settings(
        local_base_url=os.getenv("LOCAL_BASE_URL", "http://127.0.0.1:11434/v1"),
        cloud_base_url=os.getenv(
            "CLOUD_BASE_URL", "https://generativelanguage.googleapis.com/v1beta/openai/"
        ),
        cloud_api_key=os.getenv("CLOUD_API_KEY", ""),
        cloud_model=os.getenv("CLOUD_MODEL", "gemini-2.5-flash"),
        router_model=os.getenv("ROUTER_MODEL", "llama3.2:1b"),
        analyst_model=os.getenv("ANALYST_MODEL", "qwen2.5:1.5b"),
        writer_model=os.getenv("WRITER_MODEL", "qwen2.5:1.5b"),
        fact_checker_model=os.getenv("FACT_CHECKER_MODEL", "gemma3:1b"),
        jwt_secret=os.getenv("JWT_SECRET") or _FALLBACK_JWT_SECRET,
        jwt_algorithm="HS256",
        session_ttl_seconds=int(os.getenv("SESSION_TTL_SECONDS", "86400")),
        cookie_name="quillgate_session",
        force_secure_cookie=os.getenv("FORCE_SECURE_COOKIE", "false").lower() == "true",
        enable_legacy_local_session=os.getenv("ENABLE_LEGACY_LOCAL_SESSION", "false").lower() == "true",
        db_path=Path(os.getenv("QUILLGATE_DB_PATH", str(BASE_DIR / "quillgate.db"))),
        cached_sources_dir=Path(
            os.getenv("CACHED_SOURCES_DIR", str(BASE_DIR / "cached-sources"))
        ),
        max_fetch_bytes=2 * 1024 * 1024,
        fetch_timeout_seconds=10.0,
    )
