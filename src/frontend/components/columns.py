"""Table column formats. Fixed patterns keep tables and charts in the same number style in every browser locale."""

from __future__ import annotations

import streamlit as st

from .theme import palette


def points(value: float | None) -> float | None:
    """A 0..1 share as percentage points, which is what the formats below expect."""
    return None if value is None else value * 100


def percent(width: int = 90):
    return st.column_config.NumberColumn(format="%.1f%%", width=width)


def share(threat: bool = False, width: int | None = None):
    color = palette().attack if threat else palette().accent
    return st.column_config.ProgressColumn(format="%.1f%%", min_value=0, max_value=100, color=color, width=width)


def count(width: int = 90):
    return st.column_config.NumberColumn(format="%,d", width=width)


def alerts() -> dict:
    """Formats for layout.alert_table()."""
    return {
        "Level": st.column_config.ImageColumn("", width=48),
        "Confidence": percent(),
        "Detected": st.column_config.DatetimeColumn(format="D MMM, HH:mm:ss"),
    }
