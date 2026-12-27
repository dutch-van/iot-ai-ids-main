"""WebSocket client for live events.

One background thread per server process keeps the connection open, reconnects
with increasing delays, and stores recent events in bounded buffers. Pages read
an immutable snapshot and never touch the socket.
"""

from __future__ import annotations

import json
import threading
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

import websocket
from pydantic import ValidationError

from .schemas import Alert, LiveEvent, Prediction, TrafficRate

MAX_MESSAGE_BYTES = 64_000
MAX_RETRY_SECONDS = 30.0


class LinkState(StrEnum):
    CONNECTING = "connecting"
    LIVE = "live"
    RECONNECTING = "reconnecting"
    STOPPED = "stopped"


@dataclass(frozen=True)
class LivePrediction:
    at: datetime
    prediction: Prediction


@dataclass(frozen=True)
class LiveRate:
    at: datetime
    rate: TrafficRate


@dataclass(frozen=True)
class LiveSnapshot:
    state: LinkState
    predictions: tuple[LivePrediction, ...]  # oldest first
    alerts: tuple[Alert, ...]  # newest first
    rates: tuple[LiveRate, ...]  # oldest first
    delays_ms: tuple[float, ...]  # event created -> event received here
    last_event_at: datetime | None
    reconnects: int
    ignored: int


class LiveClient:
    def __init__(self, url: str, token: str | None = None, first_retry_seconds: float = 1.0):
        self._url = url
        self._headers = [f"Authorization: Bearer {token}"] if token else []
        self._first_retry = first_retry_seconds
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._socket: websocket.WebSocketApp | None = None
        self._state = LinkState.CONNECTING
        self._predictions: deque[LivePrediction] = deque(maxlen=400)
        self._alerts: deque[Alert] = deque(maxlen=50)
        self._rates: deque[LiveRate] = deque(maxlen=300)
        self._delays: deque[float] = deque(maxlen=300)
        self._last_event_at: datetime | None = None
        self._reconnects = 0
        self._ignored = 0

    def start(self) -> LiveClient:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="ids-live-feed", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._socket:
            self._socket.close()
        if self._thread:
            self._thread.join(timeout=3)
        with self._lock:
            self._state = LinkState.STOPPED

    def snapshot(self) -> LiveSnapshot:
        with self._lock:
            return LiveSnapshot(
                state=self._state,
                predictions=tuple(self._predictions),
                alerts=tuple(self._alerts),
                rates=tuple(self._rates),
                delays_ms=tuple(self._delays),
                last_event_at=self._last_event_at,
                reconnects=self._reconnects,
                ignored=self._ignored,
            )

    # Connection ------------------------------------------------------------

    def _run(self) -> None:
        delay = self._first_retry
        while not self._stop.is_set():
            opened = threading.Event()
            self._socket = websocket.WebSocketApp(
                self._url,
                header=self._headers,
                on_open=lambda _, opened=opened: self._opened(opened),
                on_message=lambda _, message: self.receive(message),
            )
            # Pings detect a silent, half-open connection within about 15 seconds.
            self._socket.run_forever(ping_interval=10, ping_timeout=5)
            if self._stop.is_set():
                break
            with self._lock:
                self._state = LinkState.RECONNECTING
            delay = self._first_retry if opened.is_set() else min(delay * 2, MAX_RETRY_SECONDS)
            self._stop.wait(delay)

    def _opened(self, opened: threading.Event) -> None:
        opened.set()
        with self._lock:
            if self._state is LinkState.RECONNECTING:
                self._reconnects += 1
            self._state = LinkState.LIVE

    # Events ----------------------------------------------------------------

    def receive(self, message: str | bytes) -> None:
        """Validate and store one message. Anything malformed is counted and dropped."""
        received = datetime.now(UTC)
        try:
            if len(message) > MAX_MESSAGE_BYTES:
                raise ValueError("message too large")
            event = LiveEvent.model_validate(json.loads(message))
            if event.timestamp.tzinfo is None:
                event.timestamp = event.timestamp.replace(tzinfo=UTC)
            with self._lock:
                self._store(event)
                self._last_event_at = received
                self._delays.append(max(0.0, (received - event.timestamp).total_seconds() * 1000))
        except (ValueError, ValidationError):
            with self._lock:
                self._ignored += 1

    def _store(self, event: LiveEvent) -> None:
        if event.type == "prediction":
            self._predictions.append(LivePrediction(event.timestamp, Prediction.model_validate(event.data)))
        elif event.type == "traffic":
            self._rates.append(LiveRate(event.timestamp, TrafficRate.model_validate(event.data)))
        elif event.type == "alert.created":
            self._alerts.appendleft(Alert.model_validate(event.data))
        elif event.type == "alert.updated":
            changed = Alert.model_validate(event.data)
            for index, alert in enumerate(self._alerts):
                if alert.alert_id == changed.alert_id:
                    self._alerts[index] = changed
