"""REST client for the IDS backend. Pages never call httpx directly."""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime
from typing import Any, TypeVar
from urllib.parse import quote

import httpx
from pydantic import ValidationError

from .schemas import AlertDetail, AlertPage, ApiModel, Health, Metrics, ModelInfo, TrafficSummary

T = TypeVar("T", bound=ApiModel)

# After a refused connection, fail at once for this long. A page makes several requests, and
# waiting for each to be refused in turn would leave the screen blank for many seconds.
OFFLINE_PAUSE_SECONDS = 4.0


class ApiError(Exception):
    """A failed request, described in words an operator can act on."""

    def __init__(self, message: str, hint: str, status: int | None = None):
        super().__init__(message)
        self.message, self.hint, self.status = message, hint, status

    def __reduce__(self):
        return type(self), (self.message, self.hint, self.status)


def _unreachable() -> ApiError:
    return ApiError("The backend is not reachable.", "Check that it is running and that IDS_API_URL is right.")


def _error_for(response: httpx.Response) -> ApiError:
    code = response.status_code
    if code in (401, 403):
        return ApiError("The backend refused this request.", "Check the operator key, then try again.", code)
    if code == 404:
        return ApiError("The backend has no such record.", "It may have been removed, or the address is wrong.", code)
    if code in (400, 422):
        return ApiError("The backend rejected the request as invalid.", "Change the filters and try again.", code)
    if code == 429:
        return ApiError("The backend is limiting requests.", "Wait a few seconds, then retry.", code)
    # Server error bodies can contain internals, so they are never shown.
    return ApiError(f"The backend failed with status {code}.", "Check the backend logs for the cause.", code)


class ApiClient:
    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        timeout: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ):
        headers = {"Accept": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self._http = httpx.Client(
            base_url=base_url,
            headers=headers,
            timeout=httpx.Timeout(timeout, connect=min(timeout, 2.0)),
            transport=transport,
        )
        self._offline_until = 0.0
        self._timings: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    # Endpoints -------------------------------------------------------------

    def health(self) -> Health:
        return self._get("/health", Health)

    def model_info(self) -> ModelInfo:
        return self._get("/model/info", ModelInfo)

    def metrics(self, window: str) -> Metrics:
        return self._get("/metrics", Metrics, {"window": window})

    def traffic_summary(self, window: str) -> TrafficSummary:
        return self._get("/traffic/summary", TrafficSummary, {"window": window})

    def alerts(
        self,
        *,
        status: tuple[str, ...] = (),
        severity: tuple[str, ...] = (),
        attack_family: tuple[str, ...] = (),
        search: str = "",
        since: datetime | None = None,
        sort: str = "-created_at",
        limit: int = 25,
        offset: int = 0,
    ) -> AlertPage:
        params = {
            "status": list(status),
            "severity": list(severity),
            "attack_family": list(attack_family),
            "search": search.strip() or None,
            "since": since.isoformat() if since else None,
            "sort": sort,
            "limit": limit,
            "offset": offset,
        }
        return self._get("/alerts", AlertPage, {k: v for k, v in params.items() if v not in (None, [])})

    def alert(self, alert_id: str) -> AlertDetail:
        return self._get(f"/alerts/{quote(alert_id, safe='')}", AlertDetail, label="/alerts/{id}")

    def update_alert(self, alert_id: str, status: str, operator_key: str, note: str | None = None) -> AlertDetail:
        """Change an incident's status. The backend decides whether the key allows it."""
        return self._request(
            "PATCH",
            f"/alerts/{quote(alert_id, safe='')}",
            AlertDetail,
            label="PATCH /alerts/{id}",
            json={"status": status, "note": note or None},
            headers={"Authorization": f"Bearer {operator_key}"},
        )

    # Measurements ----------------------------------------------------------

    def timings(self) -> dict[str, list[float]]:
        """Recent round-trip times in milliseconds, per endpoint."""
        with self._lock:
            return {name: list(values) for name, values in self._timings.items()}

    # Internals -------------------------------------------------------------

    def _get(self, path: str, model: type[T], params: dict | None = None, label: str | None = None) -> T:
        return self._request("GET", path, model, label=label or path, params=params)

    def _request(self, method: str, path: str, model: type[T], *, label: str, **options: Any) -> T:
        if time.monotonic() < self._offline_until:
            raise _unreachable()
        started = time.perf_counter()
        try:
            response = self._http.request(method, path, **options)
        except (httpx.ConnectError, httpx.ConnectTimeout) as error:
            self._offline_until = time.monotonic() + OFFLINE_PAUSE_SECONDS
            raise _unreachable() from error
        except httpx.TimeoutException as error:
            raise ApiError("The backend took too long to answer.", "It may be overloaded. Retry shortly.") from error
        except httpx.HTTPError as error:
            raise _unreachable() from error
        if response.is_error:
            raise _error_for(response)
        elapsed = (time.perf_counter() - started) * 1000
        with self._lock:
            self._timings.setdefault(label, deque(maxlen=100)).append(elapsed)
        try:
            return model.model_validate(response.json())
        except (ValueError, ValidationError) as error:
            raise ApiError(
                f"The backend's answer for {label} does not match the API contract.",
                "Compare it with docs/frontend/api-requirements.md.",
            ) from error
