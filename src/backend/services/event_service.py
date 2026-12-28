"""WebSocket event hub for live dashboard notifications."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import Any


def build_event(event_type: str, data: dict[str, Any], timestamp: datetime | None = None) -> dict[str, Any]:
    """Build a JSON-serializable envelope matching the WS /ws/live contract."""
    ts = timestamp or datetime.now(UTC)
    return {
        "type": event_type,
        "timestamp": ts.isoformat().replace("+00:00", "Z"),
        "data": data,
    }


class EventHub:
    """Broadcasts live detection events to connected WebSocket clients."""

    def __init__(self, max_queue_size: int = 500) -> None:
        self.max_queue_size = max_queue_size
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a subscriber queue for outgoing WebSocket messages."""
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self.max_queue_size)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove a subscriber queue after disconnect."""
        self._subscribers.discard(queue)

    def publish(self, message: dict[str, Any]) -> None:
        """Fan out an event message, dropping the oldest item for slow clients."""
        for queue in tuple(self._subscribers):
            if queue.full():
                try:
                    queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                pass

    @property
    def subscriber_count(self) -> int:
        """Return number of active WebSocket subscribers."""
        return len(self._subscribers)
