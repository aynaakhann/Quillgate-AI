"""Authentication: Argon2id passwords, scrypt session keys, JWT httpOnly cookies, and rate limiting."""

from __future__ import annotations

import re
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlmodel import select

from app.config import get_settings
from app.storage import (
    User,
    derive_fernet_key,
    generate_kdf_salt,
    get_session,
)

_PASSWORD_HASHER = PasswordHasher()
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-@]{3,50}$")
SESSION_INDICATOR_COOKIE = "privascout_has_session"

# Ephemeral in-memory Fernet keys keyed by JWT ID (jti). Never persisted to disk.
_SESSION_KEYS: dict[str, tuple[bytes, float]] = {}

limiter = Limiter(key_func=get_remote_address)
router = APIRouter(prefix="/api/auth", tags=["auth"])


class AuthCredentials(BaseModel):
    """Login and registration request body."""

    username: str = Field(min_length=3, max_length=50)
    password: str = Field(min_length=8, max_length=128)


@dataclass(frozen=True)
class CurrentUser:
    """Authenticated user context including the session-only Fernet key."""

    id: int
    username: str
    fernet_key: bytes
    jti: str


def clear_session_keys() -> None:
    """Clear all in-memory session encryption keys (used on logout/tests)."""
    _SESSION_KEYS.clear()


def _prune_expired_sessions() -> None:
    now = time.time()
    expired = [k for k, (_, exp_ts) in _SESSION_KEYS.items() if exp_ts <= now]
    for k in expired:
        _SESSION_KEYS.pop(k, None)


def _issue_session_response(
    request: Request,
    user: User,
    fernet_key: bytes,
    status_code: int = status.HTTP_200_OK,
) -> JSONResponse:
    settings = get_settings()
    _prune_expired_sessions()
    jti = secrets.token_urlsafe(24)
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=settings.session_ttl_seconds)
    _SESSION_KEYS[jti] = (fernet_key, exp_dt.timestamp())

    token = jwt.encode(
        {
            "sub": str(user.id),
            "username": user.username,
            "jti": jti,
            "iat": int(now_dt.timestamp()),
            "exp": int(exp_dt.timestamp()),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )

    is_https = request.url.scheme == "https" or settings.force_secure_cookie
    resp = JSONResponse(
        content={"id": user.id, "username": user.username},
        status_code=status_code,
    )
    resp.set_cookie(
        key=settings.cookie_name,
        value=token,
        httponly=True,
        samesite="strict",
        secure=is_https,
        max_age=settings.session_ttl_seconds,
        path="/",
    )
    resp.set_cookie(
        key=SESSION_INDICATOR_COOKIE,
        value="1",
        httponly=False,
        samesite="strict",
        secure=is_https,
        max_age=settings.session_ttl_seconds,
        path="/",
    )
    return resp


def get_current_user(request: Request) -> CurrentUser:
    """FastAPI dependency validating JWT cookie and in-memory session key."""
    settings = get_settings()
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
        ) from exc

    jti = payload.get("jti")
    sub = payload.get("sub")
    if not jti or not sub:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token",
        )

    session_entry = _SESSION_KEYS.get(str(jti))
    if not session_entry or session_entry[1] <= time.time():
        _SESSION_KEYS.pop(str(jti), None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired; please log in again",
        )

    with get_session() as db:
        user = db.exec(select(User).where(User.id == int(sub))).first()
    if not user or user.id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    return CurrentUser(
        id=user.id,
        username=user.username,
        fernet_key=session_entry[0],
        jti=str(jti),
    )


@router.post("/register")
@limiter.limit("5/minute")
def register(request: Request, creds: AuthCredentials) -> JSONResponse:
    """Register a new local user with Argon2id password hash and scrypt salt."""
    username = creds.username.strip()
    if not _USERNAME_RE.match(username):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username must be 3-50 characters (letters, digits, _ . - @)",
        )

    with get_session() as db:
        existing = db.exec(select(User).where(User.username == username)).first()
        if existing:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Username already exists",
            )
        kdf_salt = generate_kdf_salt()
        user = User(
            username=username,
            password_hash=_PASSWORD_HASHER.hash(creds.password),
            kdf_salt=kdf_salt,
        )
        db.add(user)
        db.commit()
        db.refresh(user)

    fernet_key = derive_fernet_key(creds.password, user.kdf_salt)
    return _issue_session_response(
        request, user, fernet_key, status_code=status.HTTP_201_CREATED
    )


@router.post("/login")
@limiter.limit("5/minute")
def login(request: Request, creds: AuthCredentials) -> JSONResponse:
    """Authenticate user with Argon2id and issue an httpOnly SameSite=Strict cookie."""
    username = creds.username.strip()
    with get_session() as db:
        user = db.exec(select(User).where(User.username == username)).first()
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )
        try:
            _PASSWORD_HASHER.verify(user.password_hash, creds.password)
        except VerifyMismatchError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            ) from exc

        if _PASSWORD_HASHER.check_needs_rehash(user.password_hash):
            user.password_hash = _PASSWORD_HASHER.hash(creds.password)
            db.add(user)
            db.commit()
            db.refresh(user)

    fernet_key = derive_fernet_key(creds.password, user.kdf_salt)
    return _issue_session_response(request, user, fernet_key)


def _get_or_create_local_user_and_key() -> tuple[User, bytes]:
    settings = get_settings()
    local_username = "local_researcher"
    with get_session() as db:
        user = db.exec(select(User).where(User.username == local_username)).first()
        if not user:
            kdf_salt = generate_kdf_salt()
            user = User(
                username=local_username,
                password_hash=_PASSWORD_HASHER.hash(secrets.token_urlsafe(32)),
                kdf_salt=kdf_salt,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
    return user, derive_fernet_key(settings.jwt_secret, user.kdf_salt)


def ensure_local_session_cookie(request: Request, response) -> None:
    """Attach a valid local_researcher session cookie to a page response if missing."""
    settings = get_settings()
    token = request.cookies.get(settings.cookie_name)
    if token:
        try:
            payload = jwt.decode(
                token,
                settings.jwt_secret,
                algorithms=[settings.jwt_algorithm],
            )
            jti = payload.get("jti")
            entry = _SESSION_KEYS.get(str(jti)) if jti else None
            if entry and entry[1] > time.time():
                return
        except jwt.PyJWTError:
            pass

    user, fernet_key = _get_or_create_local_user_and_key()
    _prune_expired_sessions()
    jti = secrets.token_urlsafe(24)
    now_dt = datetime.now(timezone.utc)
    exp_dt = now_dt + timedelta(seconds=settings.session_ttl_seconds)
    _SESSION_KEYS[jti] = (fernet_key, exp_dt.timestamp())

    new_token = jwt.encode(
        {
            "sub": str(user.id),
            "username": user.username,
            "jti": jti,
            "iat": int(now_dt.timestamp()),
            "exp": int(exp_dt.timestamp()),
        },
        settings.jwt_secret,
        algorithm=settings.jwt_algorithm,
    )
    is_https = request.url.scheme == "https" or settings.force_secure_cookie
    response.set_cookie(
        key=settings.cookie_name,
        value=new_token,
        httponly=True,
        samesite="strict",
        secure=is_https,
        max_age=settings.session_ttl_seconds,
        path="/",
    )
    response.set_cookie(
        key=SESSION_INDICATOR_COOKIE,
        value="1",
        httponly=False,
        samesite="strict",
        secure=is_https,
        max_age=settings.session_ttl_seconds,
        path="/",
    )


@router.post("/local-session")
def local_session(request: Request) -> JSONResponse:
    """Issue a local workspace session cookie without requiring a login screen."""
    user, fernet_key = _get_or_create_local_user_and_key()
    return _issue_session_response(request, user, fernet_key)


@router.post("/logout")
def logout(request: Request) -> JSONResponse:
    """Invalidate the current session key and clear the session cookie."""
    settings = get_settings()
    token = request.cookies.get(settings.cookie_name)
    if token:
        try:
            payload = jwt.decode(
                token,
                settings.jwt_secret,
                algorithms=[settings.jwt_algorithm],
            )
            jti = payload.get("jti")
            if jti:
                _SESSION_KEYS.pop(str(jti), None)
        except jwt.PyJWTError:
            pass

    resp = JSONResponse({"ok": True})
    resp.delete_cookie(key=settings.cookie_name, path="/", samesite="strict")
    resp.delete_cookie(key=SESSION_INDICATOR_COOKIE, path="/", samesite="strict")
    return resp


@router.get("/me")
def me(current_user: CurrentUser = Depends(get_current_user)) -> dict[str, object]:
    """Return the currently authenticated user's id and username."""
    return {"id": current_user.id, "username": current_user.username}
