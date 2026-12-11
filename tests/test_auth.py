"""Tests for authentication, cookies, security headers, protected routes, and rate limiting."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_security_headers_and_favicon_present(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    assert "default-src 'self'" in resp.headers["content-security-policy"]
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "no-referrer"

    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert 'id="app-view"' in resp.text
    assert 'id="auth-view"' not in resp.text
    assert resp.headers.get("cache-control") == "no-store"
    assert client.get("/api/stats").status_code == 200


def test_protected_routes_require_auth(client: TestClient) -> None:
    for path in ("/api/auth/me", "/api/stats", "/api/reports", "/api/audit/verify"):
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 for {path}"

    resp = client.post("/api/chat-test", json={"prompt": "hi"})
    assert resp.status_code == 401


def test_register_login_wrong_password_and_cookie_flags(client: TestClient) -> None:
    reg = client.post(
        "/api/auth/register",
        json={"username": "alice_1", "password": "strongpassword123"},
    )
    assert reg.status_code == 201
    set_cookie = reg.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "alice_1"

    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401

    bad = client.post(
        "/api/auth/login",
        json={"username": "alice_1", "password": "wrongpassword"},
    )
    assert bad.status_code == 401

    good = client.post(
        "/api/auth/login",
        json={"username": "alice_1", "password": "strongpassword123"},
    )
    assert good.status_code == 200


def test_login_rate_limit_enforced(client: TestClient) -> None:
    client.post(
        "/api/auth/register",
        json={"username": "ratelimit_user", "password": "strongpassword123"},
    )
    statuses = []
    for _ in range(6):
        r = client.post(
            "/api/auth/login",
            json={"username": "ratelimit_user", "password": "wrongpassword"},
        )
        statuses.append(r.status_code)
    assert statuses[:5] == [401, 401, 401, 401, 401]
    assert statuses[5] == 429


def test_local_session_unlinks_login_page_and_keeps_cookie_security(
    client: TestClient,
) -> None:
    resp = client.post("/api/auth/local-session")
    assert resp.status_code == 200
    assert resp.json()["username"] == "local_researcher"
    set_cookie = resp.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie
    assert client.get("/api/stats").status_code == 200
