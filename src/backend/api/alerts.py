"""Alert listing, detail retrieval, and status update endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from ..database.models import AlertRecord, PredictionRecord
from ..dependencies import get_alert_manager, get_db_session, get_event_hub, require_operator
from ..schemas.alert import (
    AlertDetailResponse,
    AlertPageResponse,
    AlertSeverity,
    AlertStatus,
    AlertStatusUpdate,
)
from ..services import AlertManager, EventHub, build_event
from ..services.alert_manager import SEVERITY_RANK

router = APIRouter(tags=["alerts"])

SORT_FIELDS = {"created_at", "severity", "confidence"}


@router.get("/alerts", response_model=AlertPageResponse)
def list_alerts(
    session: Annotated[Session, Depends(get_db_session)],
    alert_manager: Annotated[AlertManager, Depends(get_alert_manager)],
    status: Annotated[list[AlertStatus] | None, Query()] = None,
    severity: Annotated[list[AlertSeverity] | None, Query()] = None,
    attack_family: Annotated[list[str] | None, Query()] = None,
    search: Annotated[str | None, Query(max_length=100)] = None,
    since: datetime | None = None,
    sort: str = "-created_at",
    limit: Annotated[int, Query(ge=1, le=200)] = 25,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AlertPageResponse:
    """List persisted alerts with filtering, search, sorting, and pagination."""
    sort_key = sort.lstrip("-")
    if sort_key not in SORT_FIELDS:
        raise HTTPException(status_code=422, detail=f"Cannot sort by {sort!r}.")

    stmt = select(AlertRecord).options(
        joinedload(AlertRecord.prediction).joinedload(PredictionRecord.flow)
    )
    if status:
        stmt = stmt.where(AlertRecord.status.in_(status))
    if severity:
        stmt = stmt.where(AlertRecord.severity.in_(severity))
    if attack_family:
        stmt = stmt.where(AlertRecord.attack_family.in_(attack_family))
    if since is not None:
        stmt = stmt.where(AlertRecord.created_at >= since)

    rows = list(session.scalars(stmt).all())
    summaries = [alert_manager.summarize(row) for row in rows]

    needle = (search or "").strip().lower()
    if needle:
        summaries = [
            item
            for item in summaries
            if any(
                needle in str(val).lower()
                for val in (
                    item.alert_id,
                    item.flow_id,
                    item.attack_family,
                    item.source_device,
                    item.source_ip,
                    item.dest_device,
                    item.dest_ip,
                )
                if val is not None
            )
        ]

    reverse = sort.startswith("-")
    if sort_key == "severity":
        summaries.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.created_at), reverse=reverse)
    elif sort_key == "confidence":
        summaries.sort(key=lambda item: (item.confidence or 0.0, item.created_at), reverse=reverse)
    else:
        summaries.sort(key=lambda item: item.created_at, reverse=reverse)

    total = len(summaries)
    page = summaries[offset : offset + limit]
    return AlertPageResponse(items=page, total=total, limit=limit, offset=offset)


@router.get("/alerts/{alert_id}", response_model=AlertDetailResponse)
def get_alert_detail(
    alert_id: str,
    session: Annotated[Session, Depends(get_db_session)],
    alert_manager: Annotated[AlertManager, Depends(get_alert_manager)],
) -> AlertDetailResponse:
    """Return full alert details including linked prediction, flow, and audit history."""
    stmt = (
        select(AlertRecord)
        .options(
            joinedload(AlertRecord.prediction).joinedload(PredictionRecord.flow),
            joinedload(AlertRecord.history),
        )
        .where(AlertRecord.alert_id == alert_id)
    )
    alert = session.scalars(stmt).unique().first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert_manager.detail(alert)


@router.patch(
    "/alerts/{alert_id}",
    response_model=AlertDetailResponse,
    dependencies=[Depends(require_operator)],
)
def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    session: Annotated[Session, Depends(get_db_session)],
    alert_manager: Annotated[AlertManager, Depends(get_alert_manager)],
    hub: Annotated[EventHub, Depends(get_event_hub)],
) -> AlertDetailResponse:
    """Update alert lifecycle status with bearer-token authentication and audit logging."""
    stmt = (
        select(AlertRecord)
        .options(
            joinedload(AlertRecord.prediction).joinedload(PredictionRecord.flow),
            joinedload(AlertRecord.history),
        )
        .where(AlertRecord.alert_id == alert_id)
    )
    alert = session.scalars(stmt).unique().first()
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")

    alert_manager.update_status(session, alert, payload.status, note=payload.note)
    session.commit()
    session.refresh(alert)
    hub.publish(build_event("alert.updated", alert_manager.summarize(alert).model_dump(mode="json")))
    return alert_manager.detail(alert)
