"""Flow input schemas aligned with textbook section 10.1."""

from __future__ import annotations

import math
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator


class EndpointInfo(BaseModel):
    """Network endpoint metadata for source or destination."""

    model_config = ConfigDict(extra="ignore")

    device_id: str | None = Field(default=None, max_length=128)
    ip: str | None = Field(default=None, max_length=64)
    port: int | None = Field(default=None, ge=0, le=65535)


class FlowRecordInput(BaseModel):
    """Single validated flow record submitted for inference."""

    model_config = ConfigDict(extra="forbid")

    schema_version: str = Field(default="1.0", min_length=1, max_length=32)
    flow_id: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    protocol: str = Field(min_length=1, max_length=32)
    source: EndpointInfo = Field(default_factory=EndpointInfo)
    destination: EndpointInfo = Field(default_factory=EndpointInfo)
    packets: int = Field(default=0, ge=0)
    bytes: int = Field(default=0, ge=0)
    features: dict[str, float] = Field(min_length=1)

    @field_validator("features")
    @classmethod
    def validate_finite_features(cls, value: dict[str, float]) -> dict[str, float]:
        for name, number in value.items():
            if not math.isfinite(number):
                raise ValueError(f"Feature {name!r} must be a finite number")
        return value
