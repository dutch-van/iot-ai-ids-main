"""Health check endpoint."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from sqlalchemy import text
from sqlalchemy.orm import Session

from ..config import Settings
from ..dependencies import get_app_settings, get_db_session, get_inference_service
from ..schemas.common import ComponentStatus, HealthResponse
from ..services import InferenceProvider

router = APIRouter(tags=["health"])


@router.get("/health", response_model=HealthResponse)
def get_health(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    session: Annotated[Session, Depends(get_db_session)],
    inference: Annotated[InferenceProvider, Depends(get_inference_service)],
) -> HealthResponse:
    """Report backend status, active data source, database connectivity, and model readiness."""
    db_status = "ok"
    db_detail = "Connected"
    try:
        session.execute(text("SELECT 1"))
    except Exception as exc:
        db_status = "error"
        db_detail = f"Database check failed: {type(exc).__name__}"

    live_gate_closed = settings.data_source == "live" and not settings.live_feature_compatibility_approved
    if inference.is_ready and live_gate_closed:
        model_status = "blocked"
        model_detail = "Live prediction is disabled until feature compatibility is approved."
    elif inference.is_ready:
        model_status = "ok"
        model_detail = f"Loaded {inference.model_version} (schema {inference.feature_schema_version})"
    else:
        model_status = "not_configured"
        model_detail = inference.load_error or "No model artifact loaded"

    overall = "ok" if db_status == "ok" else "degraded"
    started_at: datetime = request.app.state.started_at
    uptime = max(0, int((datetime.now(UTC) - started_at).total_seconds()))

    return HealthResponse(
        status=overall,
        data_source=settings.data_source,
        version=settings.app_version,
        time=datetime.now(UTC),
        uptime_seconds=uptime,
        components=[
            ComponentStatus(name="API", status="ok", detail="FastAPI service running"),
            ComponentStatus(name="Database", status=db_status, detail=db_detail),
            ComponentStatus(name="Detection model", status=model_status, detail=model_detail),
        ],
    )
