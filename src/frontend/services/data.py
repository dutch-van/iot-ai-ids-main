"""Streamlit-side access to the backend: shared clients, short caching, last good result."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import streamlit as st

from settings import Settings, load_settings

from .api_client import ApiClient, ApiError
from .live_client import LiveClient, LiveSnapshot


@st.cache_resource
def settings() -> Settings:
    return load_settings()


# Clients are cached per class identity. Streamlit reloads edited modules, and a client built
# from the old module would raise the old ApiError, which the reloaded code cannot catch.
# A few versions may coexist because open tabs keep the old module until they rerun.
@st.cache_resource(max_entries=4, show_spinner=False)
def _api_client(version: int) -> ApiClient:
    config = settings()
    return ApiClient(config.api_url, config.api_token, config.timeout_seconds)


@st.cache_resource(max_entries=4, show_spinner=False, on_release=lambda client: client.stop())
def _live_client(version: int) -> LiveClient:
    config = settings()
    return LiveClient(config.ws_url, config.api_token).start()


def api() -> ApiClient:
    return _api_client(id(ApiClient))


def live() -> LiveSnapshot:
    return _live_client(id(LiveClient)).snapshot()


@dataclass(frozen=True)
class Loaded:
    """A backend result. After a failure, value holds the last good answer if there was one."""

    value: Any | None
    loaded_at: datetime | None = None
    error: ApiError | None = None


# Several people watching the same page share one request every few seconds.
# cache_resource stores the parsed object itself, so treat results as read-only. cache_data
# would pickle it, which fails after Streamlit reloads an edited module.
@st.cache_resource(ttl=3, max_entries=200, show_spinner=False)
def _request(method: str, params: tuple) -> tuple[Any, datetime]:
    return getattr(api(), method)(**dict(params)), datetime.now(UTC)


def load(method: str, **params: Any) -> Loaded:
    """Call an ApiClient read method, falling back to this session's last good result."""
    key = (method, tuple(sorted(params.items())))
    history: dict = st.session_state.setdefault("_last_good", {})
    try:
        value, loaded_at = _request(*key)
    except ApiError as error:
        value, loaded_at = history.get(key, (None, None))
        return Loaded(value, loaded_at, error)
    history.pop(key, None)
    history[key] = (value, loaded_at)
    while len(history) > 40:
        history.pop(next(iter(history)))
    return Loaded(value, loaded_at)


def change_status(alert_id: str, status: str, operator_key: str, note: str | None) -> None:
    api().update_alert(alert_id, status, operator_key, note)
    _request.clear()
