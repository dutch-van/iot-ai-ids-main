"""Single and batch prediction endpoints."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from ..config import Settings
from ..database.models import FlowRecord, PredictionRecord
from ..dependencies import (
    get_alert_manager,
    get_app_settings,
    get_db_session,
    get_event_hub,
    get_inference_service,
)
from ..schemas.flow import FlowRecordInput
from ..schemas.prediction import (
    BatchPredictionRequest,
    BatchPredictionResponse,
    PredictionResponse,
)
from ..services import (
    AlertManager,
    EventHub,
    InferenceError,
    InferenceProvider,
    ModelNotReadyError,
    SchemaMismatchError,
    build_event,
)

router = APIRouter(tags=["prediction"])


def _require_approved_feature_source(settings: Settings) -> None:
    if settings.data_source == "live" and not settings.live_feature_compatibility_approved:
        raise HTTPException(
            status_code=503,
            detail="Live inference is disabled until feature compatibility is approved.",
        )


def _run_and_persist_single(
    flow_input: FlowRecordInput,
    session: Session,
    inference: InferenceProvider,
    alert_manager: AlertManager,
    hub: EventHub,
) -> PredictionResponse:
    try:
        result = inference.predict(flow_input.features, flow_input.schema_version)
    except ModelNotReadyError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except SchemaMismatchError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except InferenceError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    now = datetime.now(UTC)
    existing_flow = session.get(FlowRecord, flow_input.flow_id)
    if existing_flow is not None:
        raise HTTPException(status_code=409, detail=f"Flow {flow_input.flow_id!r} already exists.")

    flow_row = FlowRecord(
        flow_id=flow_input.flow_id,
        timestamp=flow_input.timestamp,
        protocol=flow_input.protocol,
        source_metadata=flow_input.source.model_dump(exclude_none=True),
        destination_metadata=flow_input.destination.model_dump(exclude_none=True),
        packets=flow_input.packets,
        bytes=flow_input.bytes,
        feature_schema_version=flow_input.schema_version,
        features=flow_input.features,
        created_at=now,
    )
    session.add(flow_row)

    prediction_id = f"pred-{uuid.uuid4().hex[:12]}"
    pred_row = PredictionRecord(
        prediction_id=prediction_id,
        flow_id=flow_input.flow_id,
        predicted_class=result.predicted_class,
        is_attack=result.is_attack,
        confidence=result.confidence,
        probabilities=result.probabilities,
        model_version=result.model_version,
        inference_latency_ms=result.inference_latency_ms,
        created_at=now,
    )
    session.add(pred_row)
    session.flush()

    alert_outcome = alert_manager.process_prediction(session, flow_row, pred_row)
    alert_id = alert_outcome[0].alert_id if alert_outcome else None
    session.commit()

    response = PredictionResponse(
        prediction_id=pred_row.prediction_id,
        flow_id=flow_row.flow_id,
        predicted_class=pred_row.predicted_class,
        is_attack=pred_row.is_attack,
        confidence=pred_row.confidence,
        probabilities=pred_row.probabilities,
        model_version=pred_row.model_version,
        inference_latency_ms=pred_row.inference_latency_ms,
        protocol=flow_row.protocol,
        source_device=flow_input.source.device_id,
        source_ip=flow_input.source.ip,
        dest_device=flow_input.destination.device_id,
        dest_ip=flow_input.destination.ip,
        created_at=now,
        alert_id=alert_id,
    )

    hub.publish(build_event("prediction", response.model_dump(mode="json"), timestamp=now))
    if alert_outcome:
        alert_row, created = alert_outcome
        event_type = "alert.created" if created else "alert.updated"
        summary_payload = alert_manager.summarize(alert_row).model_dump(mode="json")
        hub.publish(build_event(event_type, summary_payload, timestamp=now))
    return response


@router.post("/predict", response_model=PredictionResponse)
def predict_single(
    flow: FlowRecordInput,
    settings: Annotated[Settings, Depends(get_app_settings)],
    session: Annotated[Session, Depends(get_db_session)],
    inference: Annotated[InferenceProvider, Depends(get_inference_service)],
    alert_manager: Annotated[AlertManager, Depends(get_alert_manager)],
    hub: Annotated[EventHub, Depends(get_event_hub)],
) -> PredictionResponse:
    """Validate and classify a single network flow record."""
    _require_approved_feature_source(settings)
    return _run_and_persist_single(flow, session, inference, alert_manager, hub)


@router.post("/predict/batch", response_model=BatchPredictionResponse)
def predict_batch(
    payload: BatchPredictionRequest,
    settings: Annotated[Settings, Depends(get_app_settings)],
    session: Annotated[Session, Depends(get_db_session)],
    inference: Annotated[InferenceProvider, Depends(get_inference_service)],
    alert_manager: Annotated[AlertManager, Depends(get_alert_manager)],
    hub: Annotated[EventHub, Depends(get_event_hub)],
) -> BatchPredictionResponse:
    """Validate and classify a batch of network flow records."""
    _require_approved_feature_source(settings)
    if len(payload.flows) > settings.max_batch_size:
        raise HTTPException(
            status_code=413,
            detail=f"Batch size exceeds limit of {settings.max_batch_size} flows.",
        )
    results = [
        _run_and_persist_single(flow, session, inference, alert_manager, hub)
        for flow in payload.flows
    ]
    return BatchPredictionResponse(count=len(results), predictions=results)
