"""Dashboard configuration, read from environment variables or a local .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from dotenv import load_dotenv


@dataclass(frozen=True)
class Settings:
    api_url: str
    ws_url: str
    timeout_seconds: float
    # repr=False keeps the token out of logs, tracebacks and Streamlit output.
    api_token: str | None = field(default=None, repr=False)


def websocket_url(api_url: str) -> str:
    """Derive the live endpoint from the REST base URL (http -> ws, https -> wss)."""
    parts = urlsplit(api_url)
    scheme = "wss" if parts.scheme == "https" else "ws"
    return urlunsplit((scheme, parts.netloc, f"{parts.path.rstrip('/')}/ws/live", "", ""))


def load_settings() -> Settings:
    load_dotenv()
    api_url = (os.getenv("IDS_API_URL") or "http://127.0.0.1:8000").rstrip("/")
    if urlsplit(api_url).scheme not in {"http", "https"}:
        raise ValueError("IDS_API_URL must start with http:// or https://")
    return Settings(
        api_url=api_url,
        ws_url=os.getenv("IDS_WS_URL") or websocket_url(api_url),
        timeout_seconds=float(os.getenv("IDS_API_TIMEOUT") or 5),
        api_token=os.getenv("IDS_API_TOKEN") or None,
    )
