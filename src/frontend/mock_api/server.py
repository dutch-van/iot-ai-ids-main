"""Mock backend implementing the dashboard's half of the API contract.

Run from src/frontend:  python -m uvicorn mock_api.server:app --port 8000

It exists so the dashboard can be developed before the real backend is ready,
and it says so: /health reports data_source "mock", which the dashboard shows
on every page.
"""

from __future__ import annotations

import asyncio
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from .sample_model import MODEL_VERSION, SCHEMA_VERSION, model_info
from .simulation import SEVERITY_ORDER, Simulation, event, iso, summary

Window = Literal["15m", "1h", "6h", "24h"]
Status = Literal["new", "acknowledged", "resolved", "false_positive"]
Severity = Literal["low", "medium", "high", "critical"]
SORT_KEYS = {
    "created_at": lambda a: a["created_at"],
    "severity": lambda a: (SEVERITY_ORDER[a["severity"]], a["created_at"]),
    "confidence": lambda a: a["confidence"],
}


class StatusChange(BaseModel):
    status: Status
    note: str | None = Field(default=None, max_length=500)


class Hub:
    """Fans simulation events out to every connected dashboard."""

    def __init__(self) -> None:
        self.queues: set[asyncio.Queue] = set()

    def publish(self, message: dict) -> None:
        for queue in self.queues:
            if queue.full():  # drop the oldest event for a slow client
                queue.get_nowait()
            queue.put_nowait(message)


def create_app(seed: int = 11, operator_token: str | None = None) -> FastAPI:
    simulation, hub = Simulation(seed), Hub()
    expected_token = operator_token or os.getenv("MOCK_OPERATOR_TOKEN") or "lab-operator"

    async def run_simulation() -> None:
        while True:
            for message in simulation.tick():
                hub.publish(message)
            await asyncio.sleep(1)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        task = asyncio.create_task(run_simulation())
        yield
        task.cancel()

    app = FastAPI(title="IoT AI IDS mock API", version="0.1", lifespan=lifespan)

    def require_operator(authorization: Annotated[str | None, Header()] = None) -> None:
        supplied = (authorization or "").removeprefix("Bearer ").strip()
        if not secrets.compare_digest(supplied.encode(), expected_token.encode()):
            raise HTTPException(401, "Operator key missing or not recognised.")

    def find(alert_id: str) -> dict:
        if alert_id not in simulation.alerts:
            raise HTTPException(404, "Alert not found.")
        return simulation.alerts[alert_id]

    @app.get("/health")
    def health() -> dict:
        def component(name: str, detail: str, status: str = "ok") -> dict:
            return {"name": name, "status": status, "detail": detail}

        return {
            "status": "ok",
            "data_source": "mock",
            "version": app.version,
            "time": iso(datetime.now(UTC)),
            "uptime_seconds": int((datetime.now(UTC) - simulation.started_at).total_seconds()),
            "components": [
                component("API", "Mock server"),
                component("Database", "In memory, resets on restart", "not_configured"),
                component("Detection model", "Sample predictions, no model loaded", "not_configured"),
                component("MQTT broker", "Not part of the mock", "not_configured"),
                component("Flow collector", "Simulated flow records", "not_configured"),
            ],
        }

    @app.get("/model/info")
    def get_model_info() -> dict:
        return model_info()

    @app.get("/metrics")
    def metrics(window: Window = "1h") -> dict:
        return simulation.metrics(window)

    @app.get("/traffic/summary")
    def traffic_summary(window: Window = "1h") -> dict:
        return simulation.traffic(window)

    @app.get("/alerts")
    def list_alerts(
        status: Annotated[list[Status] | None, Query()] = None,
        severity: Annotated[list[Severity] | None, Query()] = None,
        attack_family: Annotated[list[str] | None, Query()] = None,
        search: Annotated[str | None, Query(max_length=100)] = None,
        since: datetime | None = None,
        sort: str = "-created_at",
        limit: Annotated[int, Query(ge=1, le=200)] = 25,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict:
        if sort.lstrip("-") not in SORT_KEYS:
            raise HTTPException(422, f"Cannot sort by {sort!r}.")
        needle = (search or "").strip().lower()
        searched = ("alert_id", "flow_id", "attack_family", "source_device", "source_ip", "dest_device", "dest_ip")
        items = [
            a
            for a in simulation.alerts.values()
            if (not status or a["status"] in status)
            and (not severity or a["severity"] in severity)
            and (not attack_family or a["attack_family"] in attack_family)
            and (since is None or a["created_at"] >= iso(since))
            and (not needle or any(needle in str(a[key]).lower() for key in searched))
        ]
        items.sort(key=SORT_KEYS[sort.lstrip("-")], reverse=sort.startswith("-"))
        page = [summary(a) for a in items[offset : offset + limit]]
        return {"items": page, "total": len(items), "limit": limit, "offset": offset}

    @app.get("/alerts/{alert_id}")
    def get_alert(alert_id: str) -> dict:
        return find(alert_id)

    @app.patch("/alerts/{alert_id}", dependencies=[Depends(require_operator)])
    def update_alert(alert_id: str, change: StatusChange) -> dict:
        find(alert_id)
        alert = simulation.set_status(alert_id, change.status, change.note)
        hub.publish(event("alert.updated", datetime.now(UTC), summary(alert)))
        return alert

    @app.websocket("/ws/live")
    async def live(socket: WebSocket) -> None:
        await socket.accept()
        queue: asyncio.Queue = asyncio.Queue(maxsize=500)
        hub.queues.add(queue)
        hello = {"model_version": MODEL_VERSION, "schema_version": SCHEMA_VERSION}
        try:
            await socket.send_json(event("hello", datetime.now(UTC), hello))
            while True:
                await socket.send_json(await queue.get())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            hub.queues.discard(queue)

    return app


app = create_app()
