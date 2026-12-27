"""Formatting and escaping.

Everything the backend returns is untrusted text. Use html() inside st.html,
markdown() inside widget labels and st.markdown, and plot() inside Plotly
labels, which also interpret a small HTML subset.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from html import escape
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import streamlit as st

MAX_TEXT = 300
STATUS_LABELS = {
    "new": "New",
    "acknowledged": "Acknowledged",
    "resolved": "Resolved",
    "false_positive": "False positive",
}


def clip(value: object, limit: int = MAX_TEXT) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else f"{text[: limit - 1]}…"


def html(value: object) -> str:
    return escape(clip(value), quote=True)


def markdown(value: object) -> str:
    return re.sub(r"([\\`*_{}\[\]()<>#+\-.!|~$:&])", r"\\\1", clip(value, 120))


def plot(value: object) -> str:
    return escape(clip(value, 60), quote=False)


def humanize(value: str) -> str:
    """'false_positive' -> 'False positive'; unknown values stay readable."""
    return STATUS_LABELS.get(value, clip(value, 40).replace("_", " ").capitalize())


def component_status(value: str) -> str:
    return "Running" if value.lower() == "ok" else humanize(value)


def number(value: float | None) -> str:
    if value is None:
        return "Not reported"
    if abs(value) >= 1_000_000:
        return f"{value / 1_000_000:.1f}M"
    if abs(value) >= 100_000:
        return f"{value / 1_000:.0f}K"
    return f"{value:,.0f}"


def percent(value: float | None, digits: int = 1) -> str:
    return "Not reported" if value is None else f"{value * 100:.{digits}f}%"


def milliseconds(value: float | None) -> str:
    return "Not reported" if value is None else f"{value:.0f} ms" if value >= 10 else f"{value:.1f} ms"


def data_size(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if abs(value) < 1000 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" or value >= 100 else f"{value:.1f} {unit}"
        value /= 1000
    raise AssertionError("unreachable")


def feature_value(value: float | None) -> str:
    return "Not reported" if value is None else f"{value:,.4g}"


def local(moment: datetime) -> datetime:
    """Convert to the viewer's own time zone."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    try:
        return moment.astimezone(ZoneInfo(st.context.timezone or "UTC"))
    except (ZoneInfoNotFoundError, ValueError):
        return moment.astimezone()


def clock(moment: datetime | None) -> str:
    return local(moment).strftime("%H:%M:%S") if moment else "Never"


def date_time(moment: datetime | None) -> str:
    return local(moment).strftime("%d %b %Y, %H:%M:%S") if moment else "Not reported"


def ago(moment: datetime) -> str:
    seconds = max(0, (datetime.now(UTC) - local(moment)).total_seconds())
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{seconds // 60:.0f} min ago"
    if seconds < 86400:
        return f"{seconds // 3600:.0f} h ago"
    return f"{seconds // 86400:.0f} d ago"
