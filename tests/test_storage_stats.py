"""Tests for Fernet report encryption, user isolation, audit chain, stats, and data deletion."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlmodel import select

from app.stats import compute_run_stats
from app.storage import (
    AuditLog,
    Report,
    append_audit_entry,
    derive_fernet_key,
    get_session,
    save_encrypted_report,
    verify_audit_chain,
)


def test_encrypted_storage_isolation_and_delete(
    client: TestClient, isolated_env: Path
) -> None:
    # Register user A and save an encrypted report directly via storage
    r_a = client.post(
        "/api/auth/register",
        json={"username": "user_alpha", "password": "alpha_password_123"},
    )
    assert r_a.status_code == 201
    uid_a = r_a.json()["id"]

    with get_session(isolated_env) as db:
        from app.storage import User

        user_a = db.exec(select(User).where(User.id == uid_a)).first()
        key_a = derive_fernet_key("alpha_password_123", user_a.kdf_salt)
        rep = save_encrypted_report(
            session=db,
            user_id=uid_a,
            fernet_key=key_a,
            route="local",
            level="Sensitive",
            claims_supported=3,
            claims_unsupported=1,
            bytes_local=4000,
            bytes_cloud=0,
            payload={
                "topic": "Top Secret Diagnosis",
                "markdown": "Confidential blood test results [1].",
                "sources": [],
                "claim_checks": [],
                "is_health_topic": True,
            },
        )
        append_audit_entry(db, uid_a, "local", 4000, 0, False)
        append_audit_entry(db, uid_a, "local", 1200, 0, False)

        # Raw database blob must NOT expose plaintext
        assert "Top Secret Diagnosis" not in rep.encrypted_blob
        assert "Confidential blood test" not in rep.encrypted_blob

        valid, count = verify_audit_chain(db, uid_a)
        assert valid is True
        assert count == 2

    # User A can list, read, and export their own report
    assert len(client.get("/api/reports").json()) == 1
    export_resp = client.get(f"/api/reports/{rep.id}/export")
    assert export_resp.status_code == 200
    assert "Confidential blood test results" in export_resp.text

    # Stats check
    stats = client.get("/api/stats").json()
    assert stats["pct_local"] == 100.0
    assert stats["claims_verified"] == 3
    assert stats["claims_flagged"] == 1

    # Switch to User B: cannot read User A's report
    client.post("/api/auth/logout")
    r_b = client.post(
        "/api/auth/register",
        json={"username": "user_beta", "password": "beta_password_123"},
    )
    assert r_b.status_code == 201
    assert client.get(f"/api/reports/{rep.id}").status_code == 404

    # Log back in as User A and delete all data
    client.post("/api/auth/logout")
    client.post(
        "/api/auth/login",
        json={"username": "user_alpha", "password": "alpha_password_123"},
    )
    del_resp = client.delete("/api/user/data")
    assert del_resp.status_code == 200
    assert del_resp.json()["reports_deleted"] == 1
    assert del_resp.json()["audit_entries_deleted"] == 2

    with get_session(isolated_env) as db:
        assert db.exec(select(Report).where(Report.user_id == uid_a)).all() == []
        assert db.exec(select(AuditLog).where(AuditLog.user_id == uid_a)).all() == []


def test_audit_chain_detects_tampering(isolated_env: Path) -> None:
    from app.storage import User, generate_kdf_salt

    with get_session(isolated_env) as db:
        u = User(username="tamper_test", password_hash="x", kdf_salt=generate_kdf_salt())
        db.add(u)
        db.commit()
        db.refresh(u)
        e1 = append_audit_entry(db, u.id, "local", 500, 0, False)
        append_audit_entry(db, u.id, "cloud", 500, 100, True)

        valid, _ = verify_audit_chain(db, u.id)
        assert valid is True

        e1.bytes_cloud = 99999
        db.add(e1)
        db.commit()

        valid_after, _ = verify_audit_chain(db, u.id)
        assert valid_after is False


def test_stats_percentage_calculation() -> None:
    s = compute_run_stats(
        bytes_local=9400,
        bytes_cloud=600,
        claims_supported=4,
        claims_unsupported=1,
    )
    assert s["pct_local"] == 94.0
    assert s["estimated_cost_saved_usd"] > 0
    assert s["bytes_cloud"] == 600
    assert s["groundedness_pct"] == 80.0
