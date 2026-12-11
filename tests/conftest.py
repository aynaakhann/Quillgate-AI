"""Shared pytest fixtures for PrivaScout tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.auth import clear_session_keys, limiter
from app.main import app
from app.storage import _ENGINE_CACHE, init_db


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Use a fresh temporary SQLite DB and clean rate-limiter/session state per test."""
    db_file = tmp_path / "test_privascout.db"
    monkeypatch.setenv("PRIVASCOUT_DB_PATH", str(db_file))
    monkeypatch.setenv("JWT_SECRET", "test-jwt-secret-key-at-least-32-bytes-long")
    monkeypatch.setenv("CLOUD_API_KEY", "test-cloud-key")
    clear_session_keys()
    _ENGINE_CACHE.clear()
    limiter._storage.reset()
    init_db(db_file)
    return db_file


@pytest.fixture
def client(isolated_env: Path) -> TestClient:
    """FastAPI TestClient backed by an isolated temporary DB."""
    with TestClient(app) as tc:
        yield tc
