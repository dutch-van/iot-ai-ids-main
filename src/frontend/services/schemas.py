"""Typed views of backend responses.

The dashboard accepts the field names used in both the project textbook and
docs/architecture/contracts.md (for example attack_family / attack_class).
Unknown fields are ignored and optional ones default to None, so a backend that
is still growing does not break a page.
"""

from __future__ import annotations

from datetime import datetime

from pydantic import AliasChoices, BaseModel, ConfigDict, Field


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True, protected_namespaces=())


# Health --------------------------------------------------------------------


class Component(ApiModel):
    name: str
    status: str
    detail: str | None = None


class Health(ApiModel):
    status: str
    data_source: str | None = None  # "live", "replay" or "mock"
    version: str | None = None
    uptime_seconds: float | None = None
    components: list[Component] = []


# Model ---------------------------------------------------------------------


class ClassMetrics(ApiModel):
    name: str = Field(alias="class")
    precision: float
    recall: float
    f1: float
    support: int | None = None


class ConfusionMatrix(ApiModel):
    labels: list[str]
    matrix: list[list[int]]  # rows are true classes, columns are predicted classes


class Benchmark(ApiModel):
    dataset: str | None = None
    split: str | None = None
    accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    macro_f1: float | None = None
    attack_recall: float | None = None
    false_positive_rate: float | None = None
    false_negative_rate: float | None = None
    per_class: list[ClassMetrics] = []
    confusion_matrix: ConfusionMatrix | None = None


class FeatureImportance(ApiModel):
    feature: str
    importance: float


class SummaryPoint(ApiModel):
    shap_value: float
    feature_level: float  # feature value scaled to 0..1 by the backend


class FeatureSummary(ApiModel):
    feature: str
    points: list[SummaryPoint]


class Explainability(ApiModel):
    method: str | None = None
    global_importance: list[FeatureImportance] = []
    summary: list[FeatureSummary] = []


class ModelInfo(ApiModel):
    model_version: str
    model_type: str | None = None
    classification_type: str | None = None
    feature_schema_version: str | None = None
    dataset_version: str | None = None
    created_at: datetime | None = None
    classes: list[str] = []
    benchmark: Benchmark | None = None
    explainability: Explainability | None = None


# Statistics ----------------------------------------------------------------


class ClassCount(ApiModel):
    name: str = Field(alias="class")
    count: int


class Latency(ApiModel):
    median: float | None = None
    p95: float | None = None


class HistogramBin(ApiModel):
    lower: float = Field(alias="from")
    upper: float = Field(alias="to")
    count: int


class Metrics(ApiModel):
    window: str | None = None
    total_flows: int
    benign_flows: int
    malicious_flows: int
    total_alerts: int = 0
    open_alerts: int = 0
    open_alerts_by_severity: dict[str, int] = {}
    alerts_by_status: dict[str, int] = {}
    class_distribution: list[ClassCount] = []
    inference_latency_ms: Latency = Latency()
    confidence_histogram: list[HistogramBin] = []


class TrafficBucket(ApiModel):
    start: datetime
    benign: int
    malicious: int
    packets: int = 0
    bytes: int = 0


class AttackBucket(ApiModel):
    start: datetime
    attack_family: str
    count: int


class ProtocolCount(ApiModel):
    protocol: str
    flows: int


class SourceCount(ApiModel):
    device_id: str | None = None
    ip: str | None = None
    flows: int
    malicious: int = 0


class TrafficSummary(ApiModel):
    window: str | None = None
    bucket_seconds: int | None = None
    timeline: list[TrafficBucket] = []
    attack_timeline: list[AttackBucket] = []
    protocols: list[ProtocolCount] = []
    top_sources: list[SourceCount] = []


# Alerts --------------------------------------------------------------------


class Alert(ApiModel):
    alert_id: str
    severity: str
    attack_family: str = Field(validation_alias=AliasChoices("attack_family", "attack_class"))
    status: str
    created_at: datetime = Field(validation_alias=AliasChoices("created_at", "timestamp"))
    updated_at: datetime | None = None
    prediction_id: str | None = None
    flow_id: str | None = None
    description: str | None = None
    source_device: str | None = None
    source_ip: str | None = None
    dest_device: str | None = None
    dest_ip: str | None = None
    confidence: float | None = None
    model_version: str | None = None

    @property
    def source(self) -> str:
        return self.source_device or self.source_ip or "Unknown source"

    @property
    def destination(self) -> str:
        return self.dest_device or self.dest_ip or "Unknown destination"


class Prediction(ApiModel):
    flow_id: str
    predicted_class: str
    is_attack: bool
    prediction_id: str | None = None
    confidence: float | None = None
    model_version: str | None = None
    inference_latency_ms: float | None = None
    protocol: str | None = None
    source_device: str | None = None
    source_ip: str | None = None
    dest_device: str | None = None
    dest_ip: str | None = None


class Endpoint(ApiModel):
    device_id: str | None = None
    ip: str | None = None
    port: int | None = None


class Flow(ApiModel):
    flow_id: str
    timestamp: datetime | None = None
    schema_version: str | None = None
    protocol: str | None = None
    source: Endpoint = Endpoint()
    destination: Endpoint = Endpoint()
    features: dict[str, float] = {}


class Contribution(ApiModel):
    feature: str
    shap_value: float  # positive pushes towards the predicted attack class
    value: float | None = None
    benign_reference: float | None = None


class Explanation(ApiModel):
    method: str | None = None
    target_class: str | None = None
    contributions: list[Contribution] = []


class HistoryEntry(ApiModel):
    at: datetime
    status: str
    by: str | None = None
    note: str | None = None


class AlertDetail(Alert):
    prediction: Prediction | None = None
    flow: Flow | None = None
    explanation: Explanation | None = None
    history: list[HistoryEntry] = []


class AlertPage(ApiModel):
    items: list[Alert]
    total: int
    limit: int
    offset: int


# Live events ---------------------------------------------------------------


class TrafficRate(ApiModel):
    flows_per_second: float
    malicious_per_second: float = 0
    packets_per_second: float | None = None
    bytes_per_second: float | None = None


class LiveEvent(ApiModel):
    type: str
    timestamp: datetime
    data: dict = {}
