"""Alert generation, deduplication, severity rules, and lifecycle management (textbook section 5.7)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from ..database.models import (
    AlertHistoryRecord,
    AlertRecord,
    FlowRecord,
    PredictionRecord,
)
from ..logging_config import get_logger
from ..schemas.alert import (
    AlertDetailResponse,
    AlertHistoryEntry,
    AlertStatus,
    AlertSummaryResponse,
)
from ..schemas.flow import EndpointInfo, FlowRecordInput
from ..schemas.prediction import PredictionResponse

logger = get_logger("services.alert_manager")

SEVERITY_BY_ATTACK_FAMILY: dict[str, str] = {
    "ddos": "critical",
    "mirai": "critical",
    "dos": "high",
    "spoofing": "high",
    "web-based": "high",
    "web": "high",
    "brute force": "medium",
    "bruteforce": "medium",
    "brute_force": "medium",
    "reconnaissance": "low",
    "recon": "low",
}
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def determine_severity(attack_family: str, confidence: float, packets: int = 0) -> str:
    """Assign severity using documented attack-family rules and traffic context."""
    normalized = attack_family.strip().lower()
    base = SEVERITY_BY_ATTACK_FAMILY.get(normalized, "medium")
    rank = SEVERITY_RANK[base]
    # Escalate high-volume traffic anomalies when sustained packet burst occurs
    if packets >= 1000 and rank < SEVERITY_RANK["critical"]:
        rank += 1
    # Lower severity one tier only for weak low-confidence non-critical detections
    if confidence < 0.55 and rank > SEVERITY_RANK["low"] and base != "critical":
        rank -= 1
    for label, score in SEVERITY_RANK.items():
        if score == rank:
            return label
    return "medium"


def _to_summary(alert: AlertRecord) -> AlertSummaryResponse:
    pred = alert.prediction
    flow = pred.flow if pred else None
    src = flow.source_metadata if flow else {}
    dst = flow.destination_metadata if flow else {}
    return AlertSummaryResponse(
        alert_id=alert.alert_id,
        prediction_id=alert.prediction_id,
        flow_id=pred.flow_id if pred else "",
        severity=alert.severity,
        attack_family=alert.attack_family,
        status=alert.status,
        description=alert.description,
        source_device=src.get("device_id"),
        source_ip=src.get("ip"),
        dest_device=dst.get("device_id"),
        dest_ip=dst.get("ip"),
        confidence=pred.confidence if pred else None,
        model_version=pred.model_version if pred else None,
        occurrence_count=alert.occurrence_count,
        created_at=alert.created_at,
        updated_at=alert.updated_at,
    )


def _to_detail(alert: AlertRecord) -> AlertDetailResponse:
    base = _to_summary(alert)
    pred = alert.prediction
    flow = pred.flow if pred else None
    src = flow.source_metadata if flow else {}
    dst = flow.destination_metadata if flow else {}

    pred_schema = (
        PredictionResponse(
            prediction_id=pred.prediction_id,
            flow_id=pred.flow_id,
            predicted_class=pred.predicted_class,
            is_attack=pred.is_attack,
            confidence=pred.confidence,
            probabilities=pred.probabilities,
            model_version=pred.model_version,
            inference_latency_ms=pred.inference_latency_ms,
            protocol=flow.protocol if flow else None,
            source_device=src.get("device_id"),
            source_ip=src.get("ip"),
            dest_device=dst.get("device_id"),
            dest_ip=dst.get("ip"),
            created_at=pred.created_at,
            alert_id=alert.alert_id,
        )
        if pred
        else None
    )
    flow_schema = (
        FlowRecordInput(
            schema_version=flow.feature_schema_version,
            flow_id=flow.flow_id,
            timestamp=flow.timestamp,
            protocol=flow.protocol,
            source=EndpointInfo(**src),
            destination=EndpointInfo(**dst),
            packets=flow.packets,
            bytes=flow.bytes,
            features=flow.features,
        )
        if flow
        else None
    )
    history = [
        AlertHistoryEntry(at=item.at, status=item.status, by=item.by, note=item.note)
        for item in alert.history
    ]
    return AlertDetailResponse(
        **base.model_dump(),
        prediction=pred_schema,
        flow=flow_schema,
        explanation=None,
        history=history,
    )


class AlertManager:
    """Creates, deduplicates, queries, and updates persisted security alerts."""

    def __init__(self, dedup_window_seconds: int = 60) -> None:
        self.dedup_window_seconds = dedup_window_seconds

    def process_prediction(
        self,
        session: Session,
        flow: FlowRecord,
        prediction: PredictionRecord,
    ) -> tuple[AlertRecord, bool] | None:
        """Create a new alert or group into an active duplicate within the dedup window."""
        if not prediction.is_attack:
            return None

        now = datetime.now(UTC)
        cutoff = now - timedelta(seconds=self.dedup_window_seconds)
        src_device = flow.source_metadata.get("device_id")
        src_ip = flow.source_metadata.get("ip")

        if session.get_bind().dialect.name == "postgresql":
            family = prediction.predicted_class.casefold()
            lock_keys = [
                f"{len(family)}:{family}:{identity_type}:{identity}"
                for identity_type, identity in (("device", src_device), ("ip", src_ip))
                if identity
            ]
            # Serialize alert lookup and occurrence-count updates for overlapping source identities.
            for lock_key in sorted(lock_keys):
                session.execute(
                    text(
                        "SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"
                    ),
                    {"lock_key": lock_key},
                )

        candidates = session.scalars(
            select(AlertRecord)
            .join(
                PredictionRecord,
                AlertRecord.prediction_id == PredictionRecord.prediction_id,
            )
            .join(FlowRecord, PredictionRecord.flow_id == FlowRecord.flow_id)
            .where(
                AlertRecord.attack_family == prediction.predicted_class,
                AlertRecord.status == "new",
                AlertRecord.updated_at >= cutoff,
            )
            .order_by(AlertRecord.updated_at.desc())
        ).all()

        for candidate in candidates:
            cand_src = candidate.prediction.flow.source_metadata
            same_source = (src_device and cand_src.get("device_id") == src_device) or (
                src_ip and cand_src.get("ip") == src_ip
            )
            if same_source:
                candidate.occurrence_count += 1
                candidate.updated_at = now
                new_severity = determine_severity(
                    prediction.predicted_class, prediction.confidence, flow.packets
                )
                if SEVERITY_RANK[new_severity] > SEVERITY_RANK[candidate.severity]:
                    candidate.severity = new_severity
                session.flush()
                logger.info(
                    "Grouped repeated attack event into existing alert",
                    extra={
                        "context": {
                            "alert_id": candidate.alert_id,
                            "occurrence_count": candidate.occurrence_count,
                        }
                    },
                )
                return candidate, False

        severity = determine_severity(
            prediction.predicted_class, prediction.confidence, flow.packets
        )
        alert_id = f"alert-{uuid.uuid4().hex[:12]}"
        source_label = src_device or src_ip or "unknown source"
        alert = AlertRecord(
            alert_id=alert_id,
            prediction_id=prediction.prediction_id,
            severity=severity,
            attack_family=prediction.predicted_class,
            description=f"{prediction.predicted_class} detected from {source_label} on {flow.protocol}",
            status="new",
            occurrence_count=1,
            created_at=now,
            updated_at=now,
        )
        session.add(alert)
        session.flush()
        session.add(
            AlertHistoryRecord(
                alert_id=alert.alert_id,
                at=now,
                status="new",
                by="system",
                note="Alert generated by detection service",
            )
        )
        session.flush()
        logger.info(
            "Created new alert",
            extra={
                "context": {
                    "alert_id": alert.alert_id,
                    "severity": severity,
                    "attack_family": alert.attack_family,
                }
            },
        )
        return alert, True

    def summarize(self, alert: AlertRecord) -> AlertSummaryResponse:
        """Convert ORM alert record into API summary schema."""
        return _to_summary(alert)

    def detail(self, alert: AlertRecord) -> AlertDetailResponse:
        """Convert ORM alert record into expanded API detail schema."""
        return _to_detail(alert)

    def update_status(
        self,
        session: Session,
        alert: AlertRecord,
        status: AlertStatus,
        note: str | None = None,
        actor: str = "operator",
    ) -> AlertRecord:
        """Transition alert status and append an immutable audit log entry."""
        now = datetime.now(UTC)
        alert.status = status
        alert.updated_at = now
        session.add(
            AlertHistoryRecord(
                alert_id=alert.alert_id,
                at=now,
                status=status,
                by=actor,
                note=note,
            )
        )
        session.flush()
        return alert
