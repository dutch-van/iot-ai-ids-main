"""Shared API response schemas for health, model info, metrics, traffic, and WebSockets."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

WindowLiteral = Literal["15m", "1h", "6h", "24h"]


class ComponentStatus(BaseModel):
    """Health report for a single backend dependency."""

    name: str
    status: str
    detail: str | None = None


class HealthResponse(BaseModel):
    """Response returned by GET /health."""

    status: str
    data_source: str
    version: str
    time: datetime
    uptime_seconds: int
    components: list[ComponentStatus]


class ModelInfoResponse(BaseModel):
    """Response returned by GET /model/info."""

    model_config = ConfigDict(protected_namespaces=())

    model_version: str
    model_type: str | None = None
    classification_type: str | None = None
    feature_schema_version: str | None = None
    dataset_version: str | None = None
    created_at: datetime | None = None
    classes: list[str] = Field(default_factory=list)
    benchmark: dict[str, Any] | None = None
    explainability: dict[str, Any] | None = None


class ClassCount(BaseModel):
    """Distribution entry using the JSON key expected by the dashboard."""

    model_config = ConfigDict(populate_by_name=True)

    name: str = Field(alias="class")
    count: int


class LatencyStats(BaseModel):
    """Summary inference latency percentiles in milliseconds."""

    median: float | None = None
    p95: float | None = None


class HistogramBin(BaseModel):
    """Confidence histogram bin using the JSON keys expected by the dashboard."""

    model_config = ConfigDict(populate_by_name=True)

    lower: float = Field(alias="from")
    upper: float = Field(alias="to")
    count: int


class MetricsResponse(BaseModel):
    """Response returned by GET /metrics."""

    window: WindowLiteral
    total_flows: int
    benign_flows: int
    malicious_flows: int
    total_alerts: int
    open_alerts: int
    open_alerts_by_severity: dict[str, int]
    alerts_by_status: dict[str, int]
    class_distribution: list[ClassCount]
    inference_latency_ms: LatencyStats
    confidence_histogram: list[HistogramBin]


class TrafficBucket(BaseModel):
    """Time-bucketed benign and malicious traffic counts."""

    start: datetime
    benign: int
    malicious: int
    packets: int
    bytes: int


class AttackBucket(BaseModel):
    """Time-bucketed counts per attack family."""

    start: datetime
    attack_family: str
    count: int


class ProtocolCount(BaseModel):
    """Flow count grouped by network protocol."""

    protocol: str
    flows: int


class SourceCount(BaseModel):
    """Flow count grouped by source device or IP."""

    device_id: str | None = None
    ip: str | None = None
    flows: int
    malicious: int


class TrafficSummaryResponse(BaseModel):
    """Response returned by GET /traffic/summary."""

    window: WindowLiteral
    bucket_seconds: int
    timeline: list[TrafficBucket]
    attack_timeline: list[AttackBucket]
    protocols: list[ProtocolCount]
    top_sources: list[SourceCount]


class LiveEventEnvelope(BaseModel):
    """Envelope sent over WS /ws/live."""

    type: str
    timestamp: datetime
    data: dict[str, Any]
