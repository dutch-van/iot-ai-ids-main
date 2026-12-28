"""Alert and incident schemas aligned with textbook section 10.3 and dashboard requirements."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .flow import FlowRecordInput
from .prediction import PredictionResponse

AlertSeverity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["new", "acknowledged", "resolved", "false_positive"]


class AlertStatusUpdate(BaseModel):
    """Payload accepted by PATCH /alerts/{id}."""

    status: AlertStatus
    note: str | None = Field(default=None, max_length=500)


class ContributionItem(BaseModel):
    """Single feature contribution for local prediction explanation."""

    feature: str
    shap_value: float
    value: float | None = None
    benign_reference: float | None = None


class ExplanationResponse(BaseModel):
    """Optional explainability payload attached to alert detail."""

    method: str | None = None
    target_class: str | None = None
    contributions: list[ContributionItem] = Field(default_factory=list)


class AlertHistoryEntry(BaseModel):
    """Audit entry recording an alert lifecycle transition."""

    at: datetime
    status: str
    by: str | None = None
    note: str | None = None


class AlertSummaryResponse(BaseModel):
    """Summary representation returned in alert lists and WebSocket events."""

    model_config = ConfigDict(protected_namespaces=())

    alert_id: str
    prediction_id: str
    flow_id: str
    severity: AlertSeverity
    attack_family: str
    status: AlertStatus
    description: str | None = None
    source_device: str | None = None
    source_ip: str | None = None
    dest_device: str | None = None
    dest_ip: str | None = None
    confidence: float | None = None
    model_version: str | None = None
    occurrence_count: int = 1
    created_at: datetime
    updated_at: datetime


class AlertDetailResponse(AlertSummaryResponse):
    """Expanded representation returned by GET /alerts/{id}."""

    prediction: PredictionResponse | None = None
    flow: FlowRecordInput | None = None
    explanation: ExplanationResponse | None = None
    history: list[AlertHistoryEntry] = Field(default_factory=list)


class AlertPageResponse(BaseModel):
    """Paginated response returned by GET /alerts."""

    items: list[AlertSummaryResponse]
    total: int
    limit: int
    offset: int
