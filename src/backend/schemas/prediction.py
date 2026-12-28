"""Prediction request and response schemas aligned with textbook section 10.2."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from .flow import FlowRecordInput


class PredictionResponse(BaseModel):
    """Single prediction response matching both textbook and dashboard contracts."""

    model_config = ConfigDict(protected_namespaces=())

    prediction_id: str
    flow_id: str
    predicted_class: str
    is_attack: bool
    confidence: float = Field(ge=0.0, le=1.0)
    probabilities: dict[str, float] | None = None
    model_version: str
    inference_latency_ms: float = Field(ge=0.0)
    protocol: str | None = None
    source_device: str | None = None
    source_ip: str | None = None
    dest_device: str | None = None
    dest_ip: str | None = None
    created_at: datetime
    alert_id: str | None = None


class BatchPredictionRequest(BaseModel):
    """Batch prediction request payload."""

    flows: list[FlowRecordInput] = Field(min_length=1)


class BatchPredictionResponse(BaseModel):
    """Batch prediction response containing results for every submitted flow."""

    count: int
    predictions: list[PredictionResponse]
