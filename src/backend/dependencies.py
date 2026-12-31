"""Shared FastAPI dependencies for database sessions, services, and auth."""

from __future__ import annotations

import secrets
from collections.abc import Generator
from typing import Annotated

from fastapi import Header, HTTPException, Request
from sqlalchemy.orm import Session

from .config import Settings
from .services import AlertManager, EventHub, InferenceProvider


def get_app_settings(request: Request) -> Settings:
    """Return active backend settings stored on app state."""
    return request.app.state.settings


def get_db_session(request: Request) -> Generator[Session, None, None]:
    """Yield a scoped SQLAlchemy session and close it after the request."""
    session: Session = request.app.state.session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_inference_service(request: Request) -> InferenceProvider:
    """Return the shared inference service stored on app state."""
    return request.app.state.inference_service


def get_alert_manager(request: Request) -> AlertManager:
    """Return the shared alert manager stored on app state."""
    return request.app.state.alert_manager


def get_event_hub(request: Request) -> EventHub:
    """Return the shared WebSocket event hub stored on app state."""
    return request.app.state.event_hub


def require_operator(
    request: Request,
    authorization: Annotated[str | None, Header()] = None,
) -> None:
    """Verify bearer token for protected operator actions."""
    settings: Settings = request.app.state.settings
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Operator bearer token is required.")
    supplied = authorization.removeprefix("Bearer ").strip()
    if not secrets.compare_digest(supplied.encode(), settings.operator_token.encode()):
        raise HTTPException(status_code=403, detail="Invalid operator bearer token.")
