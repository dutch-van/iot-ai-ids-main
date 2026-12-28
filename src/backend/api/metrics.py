"""Metrics and traffic summary endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from ..dependencies import get_db_session
from ..schemas.common import MetricsResponse, TrafficSummaryResponse, WindowLiteral
from ..services import build_metrics, build_traffic_summary

router = APIRouter(tags=["analytics"])


@router.get("/metrics", response_model=MetricsResponse)
def get_metrics(
    session: Annotated[Session, Depends(get_db_session)],
    window: WindowLiteral = "1h",
) -> MetricsResponse:
    """Return flow counts, alert breakdown, class distribution, and latency stats."""
    return build_metrics(session, window=window)


@router.get("/traffic/summary", response_model=TrafficSummaryResponse)
def get_traffic_summary(
    session: Annotated[Session, Depends(get_db_session)],
    window: WindowLiteral = "1h",
) -> TrafficSummaryResponse:
    """Return bucketed traffic timelines, protocol totals, and top source hosts."""
    return build_traffic_summary(session, window=window)
