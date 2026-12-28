"""Live WebSocket endpoint for real-time dashboard updates."""

from __future__ import annotations

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..services import EventHub, InferenceService, build_event

router = APIRouter(tags=["live"])


@router.websocket("/ws/live")
async def live_stream(socket: WebSocket) -> None:
    """Stream prediction and alert events to connected dashboard clients."""
    hub: EventHub = socket.app.state.event_hub
    inference: InferenceService = socket.app.state.inference_service
    await socket.accept()
    queue = hub.subscribe()
    hello_payload = {
        "model_version": inference.model_version,
        "schema_version": inference.feature_schema_version,
        "model_ready": inference.is_ready,
    }
    try:
        await socket.send_json(build_event("hello", hello_payload))
        while True:
            message = await queue.get()
            await socket.send_json(message)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        hub.unsubscribe(queue)
