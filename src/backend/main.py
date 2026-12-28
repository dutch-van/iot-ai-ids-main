"""FastAPI application entrypoint and factory."""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .api import alerts, health, metrics, models, prediction, ws
from .config import Settings, get_settings
from .database import create_db_engine, create_session_factory, init_db
from .database.models import ModelVersionRecord
from .logging_config import configure_logging, get_logger
from .services import AlertManager, EventHub, InferenceService

logger = get_logger("main")


def _register_model_version(session_factory, inference: InferenceService) -> None:
    if not inference.is_ready:
        return
    with session_factory() as session:
        existing = session.get(ModelVersionRecord, inference.model_version)
        if existing is not None:
            return
        meta = inference.metadata
        record = ModelVersionRecord(
            model_version=inference.model_version,
            model_type=str(meta.get("model_type", "unknown")),
            classification_type=str(meta.get("classification_type", "unknown")),
            feature_schema_version=inference.feature_schema_version,
            dataset_version=meta.get("dataset_version"),
            evaluation_reference=meta.get("benchmark"),
        )
        session.add(record)
        session.commit()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI backend instance."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    engine = create_db_engine(cfg.database_url)
    session_factory = create_session_factory(engine)
    inference_service = InferenceService(cfg.model_dir)
    alert_manager = AlertManager(dedup_window_seconds=cfg.alert_dedup_window_seconds)
    event_hub = EventHub(max_queue_size=cfg.max_ws_queue_size)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        init_db(engine)
        inference_service.load()
        _register_model_version(session_factory, inference_service)
        app.state.started_at = datetime.now(UTC)
        logger.info(
            "Backend started",
            extra={
                "context": {
                    "version": cfg.app_version,
                    "data_source": cfg.data_source,
                    "model_ready": inference_service.is_ready,
                }
            },
        )
        yield
        engine.dispose()
        logger.info("Backend stopped")

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description="REST and WebSocket backend for the IoT AI Intrusion Detection System.",
        lifespan=lifespan,
    )

    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.inference_service = inference_service
    app.state.alert_manager = alert_manager
    app.state.event_hub = event_hub
    app.state.started_at = datetime.now(UTC)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.parsed_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception", extra={"context": {"type": type(exc).__name__}})
        return JSONResponse(status_code=500, content={"detail": "Internal server error."})

    app.include_router(health.router)
    app.include_router(models.router)
    app.include_router(prediction.router)
    app.include_router(alerts.router)
    app.include_router(metrics.router)
    app.include_router(ws.router)

    return app


app = create_app()
