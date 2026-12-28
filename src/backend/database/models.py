"""SQLAlchemy ORM models matching textbook Table 5.2."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Base declarative class for all database entities."""


class FlowRecord(Base):
    """Persisted metadata and validated feature vector for an observed flow."""

    __tablename__ = "flow_records"

    flow_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    destination_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    features: Mapped[dict[str, float]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    predictions: Mapped[list[PredictionRecord]] = relationship(back_populates="flow")


class PredictionRecord(Base):
    """Model inference result linked to a flow record."""

    __tablename__ = "predictions"

    prediction_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    flow_id: Mapped[str] = mapped_column(ForeignKey("flow_records.flow_id"), nullable=False, index=True)
    predicted_class: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    probabilities: Mapped[dict[str, float] | None] = mapped_column(JSON, nullable=True)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    inference_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    flow: Mapped[FlowRecord] = relationship(back_populates="predictions")
    alert: Mapped[AlertRecord | None] = relationship(back_populates="prediction", uselist=False)


class AlertRecord(Base):
    """Security alert generated from a malicious prediction."""

    __tablename__ = "alerts"

    alert_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    prediction_id: Mapped[str] = mapped_column(ForeignKey("predictions.prediction_id"), nullable=False, unique=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    attack_family: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new", index=True)
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)

    prediction: Mapped[PredictionRecord] = relationship(back_populates="alert")
    history: Mapped[list[AlertHistoryRecord]] = relationship(
        back_populates="alert",
        cascade="all, delete-orphan",
        order_by="AlertHistoryRecord.at.asc()",
    )


class AlertHistoryRecord(Base):
    """Immutable audit log of alert status transitions."""

    __tablename__ = "alert_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(ForeignKey("alerts.alert_id"), nullable=False, index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    by: Mapped[str | None] = mapped_column(String(64), nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)

    alert: Mapped[AlertRecord] = relationship(back_populates="history")


class ModelVersionRecord(Base):
    """Registry entry describing a loaded model artifact version."""

    __tablename__ = "model_versions"

    model_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    model_type: Mapped[str] = mapped_column(String(64), nullable=False)
    classification_type: Mapped[str] = mapped_column(String(64), nullable=False)
    feature_schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evaluation_reference: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=utc_now)
