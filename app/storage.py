"""SQLite persistence, Fernet report encryption, and hash-chained audit logging."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from cryptography.fernet import Fernet
from sqlmodel import Field, Session, SQLModel, create_engine, delete, select

from app.config import get_settings

GENESIS_HASH = "0" * 64

_ENGINE_CACHE: dict[Path, Any] = {}


class User(SQLModel, table=True):
    """Registered local user account."""

    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    password_hash: str
    kdf_salt: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Report(SQLModel, table=True):
    """Encrypted research report owned by a user."""

    id: Optional[int] = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    route: str
    level: str
    claims_supported: int = 0
    claims_unsupported: int = 0
    bytes_local: int = 0
    bytes_cloud: int = 0
    encrypted_blob: str


class AuditLog(SQLModel, table=True):
    """Hash-chained metadata-only audit entry (never stores prompts or content)."""

    id: Optional[int] = Field(default=None, primary_key=True)
    timestamp: str
    user_id: int = Field(foreign_key="user.id", index=True)
    route: str
    bytes_local: int
    bytes_cloud: int
    approval_granted: bool
    prev_hash: str
    entry_hash: str


def get_engine(db_path: Optional[Path] = None):
    """Return a cached SQLAlchemy/SQLModel engine for the configured SQLite file."""
    path = (db_path or get_settings().db_path).resolve()
    if path not in _ENGINE_CACHE:
        path.parent.mkdir(parents=True, exist_ok=True)
        _ENGINE_CACHE[path] = create_engine(
            f"sqlite:///{path}",
            connect_args={"check_same_thread": False},
        )
    return _ENGINE_CACHE[path]


def init_db(db_path: Optional[Path] = None) -> None:
    """Create database tables if they do not exist."""
    engine = get_engine(db_path)
    SQLModel.metadata.create_all(engine)


def get_session(db_path: Optional[Path] = None) -> Session:
    """Open a SQLModel session."""
    return Session(get_engine(db_path))


def generate_kdf_salt() -> str:
    """Generate a base64-encoded 16-byte random salt for scrypt key derivation."""
    return base64.b64encode(os.urandom(16)).decode("ascii")


def derive_fernet_key(password: str, salt_b64: str) -> bytes:
    """Derive a URL-safe 32-byte Fernet key from a password using scrypt."""
    salt = base64.b64decode(salt_b64.encode("ascii"))
    raw_key = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return base64.urlsafe_b64encode(raw_key)


def encrypt_payload(fernet_key: bytes, payload: dict[str, Any]) -> str:
    """Encrypt a JSON-serializable dictionary with Fernet."""
    serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return Fernet(fernet_key).encrypt(serialized).decode("ascii")


def decrypt_payload(fernet_key: bytes, token: str) -> dict[str, Any]:
    """Decrypt a Fernet token back into a dictionary."""
    plaintext = Fernet(fernet_key).decrypt(token.encode("ascii"))
    return json.loads(plaintext.decode("utf-8"))


def compute_audit_hash(
    prev_hash: str,
    timestamp: str,
    user_id: int,
    route: str,
    bytes_local: int,
    bytes_cloud: int,
    approval_granted: bool,
) -> str:
    """Compute SHA-256 hash linking an audit record to the prior record."""
    canonical = (
        f"{prev_hash}|{timestamp}|{user_id}|{route}|"
        f"{bytes_local}|{bytes_cloud}|{int(approval_granted)}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_entry(
    session: Session,
    user_id: int,
    route: str,
    bytes_local: int,
    bytes_cloud: int,
    approval_granted: bool,
) -> AuditLog:
    """Append a metadata-only entry to the user's tamper-evident audit chain."""
    last_entry = session.exec(
        select(AuditLog)
        .where(AuditLog.user_id == user_id)
        .order_by(AuditLog.id.desc())
        .limit(1)
    ).first()
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    timestamp = datetime.now(timezone.utc).isoformat()
    entry_hash = compute_audit_hash(
        prev_hash=prev_hash,
        timestamp=timestamp,
        user_id=user_id,
        route=route,
        bytes_local=bytes_local,
        bytes_cloud=bytes_cloud,
        approval_granted=approval_granted,
    )
    entry = AuditLog(
        timestamp=timestamp,
        user_id=user_id,
        route=route,
        bytes_local=bytes_local,
        bytes_cloud=bytes_cloud,
        approval_granted=approval_granted,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


def verify_audit_chain(session: Session, user_id: int) -> tuple[bool, int]:
    """Verify integrity of a user's audit hash chain. Returns (valid, entry_count)."""
    entries = list(
        session.exec(
            select(AuditLog)
            .where(AuditLog.user_id == user_id)
            .order_by(AuditLog.id.asc())
        ).all()
    )
    expected_prev = GENESIS_HASH
    for entry in entries:
        if entry.prev_hash != expected_prev:
            return False, len(entries)
        expected_hash = compute_audit_hash(
            prev_hash=entry.prev_hash,
            timestamp=entry.timestamp,
            user_id=entry.user_id,
            route=entry.route,
            bytes_local=entry.bytes_local,
            bytes_cloud=entry.bytes_cloud,
            approval_granted=entry.approval_granted,
        )
        if entry.entry_hash != expected_hash:
            return False, len(entries)
        expected_prev = entry.entry_hash
    return True, len(entries)


def save_encrypted_report(
    session: Session,
    user_id: int,
    fernet_key: bytes,
    route: str,
    level: str,
    claims_supported: int,
    claims_unsupported: int,
    bytes_local: int,
    bytes_cloud: int,
    payload: dict[str, Any],
    *,
    commit: bool = True,
) -> Report:
    """Encrypt and persist a research report."""
    report = Report(
        user_id=user_id,
        route=route,
        level=level,
        claims_supported=claims_supported,
        claims_unsupported=claims_unsupported,
        bytes_local=bytes_local,
        bytes_cloud=bytes_cloud,
        encrypted_blob=encrypt_payload(fernet_key, payload),
    )
    session.add(report)
    if commit:
        session.commit()
        session.refresh(report)
    else:
        session.flush()
    return report


def list_user_reports(
    session: Session, user_id: int, fernet_key: bytes
) -> list[dict[str, Any]]:
    """Return decrypted report summaries owned by the given user."""
    reports = list(
        session.exec(
            select(Report)
            .where(Report.user_id == user_id)
            .order_by(Report.id.desc())
        ).all()
    )
    summaries: list[dict[str, Any]] = []
    for rep in reports:
        topic = "Encrypted Report"
        try:
            decrypted = decrypt_payload(fernet_key, rep.encrypted_blob)
            topic = str(decrypted.get("topic") or topic)
        except Exception:
            topic = "Locked Report (re-login required)"
        summaries.append(
            {
                "id": rep.id,
                "topic": topic,
                "created_at": rep.created_at.isoformat(),
                "route": rep.route,
                "level": rep.level,
                "claims_supported": rep.claims_supported,
                "claims_unsupported": rep.claims_unsupported,
                "bytes_local": rep.bytes_local,
                "bytes_cloud": rep.bytes_cloud,
            }
        )
    return summaries


def get_user_report(
    session: Session, user_id: int, report_id: int, fernet_key: bytes
) -> Optional[dict[str, Any]]:
    """Fetch and decrypt a single report owned by user_id."""
    rep = session.exec(
        select(Report).where(Report.id == report_id, Report.user_id == user_id)
    ).first()
    if not rep:
        return None
    decrypted = decrypt_payload(fernet_key, rep.encrypted_blob)
    return {
        "id": rep.id,
        "created_at": rep.created_at.isoformat(),
        "route": rep.route,
        "level": rep.level,
        "claims_supported": rep.claims_supported,
        "claims_unsupported": rep.claims_unsupported,
        "bytes_local": rep.bytes_local,
        "bytes_cloud": rep.bytes_cloud,
        **decrypted,
    }


def delete_user_report(session: Session, user_id: int, report_id: int) -> bool:
    result = session.exec(delete(Report).where(Report.id == report_id, Report.user_id == user_id))
    session.commit()
    return bool(result.rowcount)


def delete_all_user_data(session: Session, user_id: int) -> dict[str, int]:
    """Permanently delete all reports and audit entries belonging to user_id."""
    reports_res = session.exec(delete(Report).where(Report.user_id == user_id))
    audit_res = session.exec(delete(AuditLog).where(AuditLog.user_id == user_id))
    session.commit()
    return {
        "reports_deleted": int(reports_res.rowcount or 0),
        "audit_entries_deleted": int(audit_res.rowcount or 0),
    }
