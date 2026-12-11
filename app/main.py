"""FastAPI application: security headers, auth routes, SSE streaming, and dashboard APIs."""

from __future__ import annotations

import json
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.agents import resolve_approval, run_research_pipeline
from app.auth import CurrentUser, ensure_local_session_cookie, get_current_user, limiter
from app.auth import router as auth_router
from app.collector import extract_upload_text
from app.config import BASE_DIR
from app.llm import resolve_local_models, stream_llm
from app.stats import compute_user_dashboard_stats
from app.storage import (
    delete_all_user_data,
    get_session,
    get_user_report,
    init_db,
    list_user_reports,
    verify_audit_chain,
)

STATIC_DIR = BASE_DIR / "static"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="PrivaScout", version="1.0.0", lifespan=lifespan)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.include_router(auth_router)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach strict security headers to every HTTP response."""
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "frame-ancestors 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers["Cache-Control"] = "no-store"
    return response


if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index(request: Request) -> FileResponse:
    """Serve the single-page PrivaScout UI directly with a local session cookie."""
    resp = FileResponse(STATIC_DIR / "index.html")
    ensure_local_session_cookie(request, resp)
    return resp


@app.get("/favicon.ico", include_in_schema=False)
def serve_favicon() -> FileResponse:
    """Serve the app icon so browser favicon requests never 404."""
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


def _sse_line(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n"


class ChatTestRequest(BaseModel):
    """Local streaming sanity-check request."""

    prompt: str = Field(min_length=1, max_length=2000)


class ApprovalRequest(BaseModel):
    """Explicit user approval/denial payload for cloud escalation."""

    approval_id: str = Field(min_length=8, max_length=128)
    approve: bool


@app.post("/api/chat-test")
async def chat_test(
    body: ChatTestRequest,
    _: CurrentUser = Depends(get_current_user),
) -> StreamingResponse:
    """Stream a local model reply token-by-token over SSE."""

    async def _gen():
        model_status = await resolve_local_models()
        if not model_status.reachable or model_status.error_message:
            yield _sse_line("error", {"message": model_status.error_message})
            return
        if model_status.warnings:
            yield _sse_line("source_warning", {"warnings": model_status.warnings})

        yield _sse_line("route", {"route": "local", "model": model_status.writer_model})
        try:
            async for token in stream_llm(
                where="local",
                model=model_status.writer_model,
                system="You are PrivaScout running locally. Be concise.",
                prompt=body.prompt,
                temperature=0.2,
            ):
                yield _sse_line("token", {"text": token})
            yield _sse_line("done", {"route": "local"})
        except Exception as exc:
            yield _sse_line("error", {"message": f"Local model error: {exc}"})

    return StreamingResponse(_gen(), media_type="text/event-stream")


@app.post("/api/research/stream")
async def research_stream(
    topic: str = Form(..., min_length=2, max_length=1000),
    urls: str = Form(""),
    use_cached: bool = Form(False),
    offline_mode: bool = Form(False),
    allow_cloud: bool = Form(False),
    files: list[UploadFile] = File(default=[]),
    current_user: CurrentUser = Depends(get_current_user),
) -> StreamingResponse:
    """Run the multi-agent research pipeline and stream SSE events."""
    uploaded_sources: list[dict[str, Any]] = []
    for upload in files:
        if not upload.filename:
            continue
        raw_bytes = await upload.read()
        if not raw_bytes:
            continue
        try:
            uploaded_sources.append(extract_upload_text(upload.filename, raw_bytes))
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc

    parsed_urls = [
        line.strip()
        for chunk in urls.splitlines()
        for line in chunk.split(",")
        if line.strip()
    ]
    run_id = secrets.token_urlsafe(12)

    async def _event_stream():
        async for evt in run_research_pipeline(
            user_id=current_user.id,
            fernet_key=current_user.fernet_key,
            topic=topic.strip(),
            urls=parsed_urls,
            uploaded_sources=uploaded_sources,
            use_cached=use_cached,
            offline_mode=offline_mode,
            allow_cloud=allow_cloud,
            run_id=run_id,
        ):
            yield _sse_line(evt["event"], evt["data"])

    return StreamingResponse(
        _event_stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@app.post("/api/research/{run_id}/approve")
def approve_cloud_run(
    run_id: str,
    body: ApprovalRequest,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Approve or deny a pending redacted payload for cloud generation."""
    ok = resolve_approval(
        run_id=run_id,
        user_id=current_user.id,
        approval_id=body.approval_id,
        approve=body.approve,
    )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Pending approval not found or expired",
        )
    return {"ok": True, "approved": body.approve}


@app.get("/api/stats")
def dashboard_stats(
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return aggregated privacy & claim verification metrics for the current user."""
    with get_session() as db:
        return compute_user_dashboard_stats(db, current_user.id)


@app.get("/api/reports")
def get_reports(
    current_user: CurrentUser = Depends(get_current_user),
) -> list[dict[str, Any]]:
    """List decrypted report summaries owned by the authenticated user."""
    with get_session() as db:
        return list_user_reports(db, current_user.id, current_user.fernet_key)


@app.get("/api/reports/{report_id}")
def get_report(
    report_id: int,
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Return a single decrypted report owned by the authenticated user."""
    with get_session() as db:
        report = get_user_report(
            db, current_user.id, report_id, current_user.fernet_key
        )
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )
    return report


@app.get("/api/reports/{report_id}/export")
def export_report_markdown(
    report_id: int,
    current_user: CurrentUser = Depends(get_current_user),
) -> Response:
    """Export a decrypted report as downloadable Markdown."""
    with get_session() as db:
        report = get_user_report(
            db, current_user.id, report_id, current_user.fernet_key
        )
    if not report:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found",
        )
    lines = [f"# {report.get('topic', 'PrivaScout Report')}\n"]
    lines.append(str(report.get("markdown", "")))
    sources = report.get("sources") or []
    if sources:
        lines.append("\n\n## Sources\n")
        for src in sources:
            lines.append(
                f"- [{src.get('id')}] {src.get('title')} ({src.get('source_ref')})"
            )
    content = "\n".join(lines)
    return Response(
        content=content,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="privascout-report-{report_id}.md"'
        },
    )


@app.get("/api/audit/verify")
def audit_verify(
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Verify integrity of the authenticated user's hash-chained audit log."""
    with get_session() as db:
        valid, count = verify_audit_chain(db, current_user.id)
    return {"valid": valid, "entries": count}


@app.delete("/api/user/data")
def delete_my_data(
    current_user: CurrentUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Permanently delete all reports and audit records for the current user."""
    with get_session() as db:
        deleted = delete_all_user_data(db, current_user.id)
    return {"ok": True, **deleted}
