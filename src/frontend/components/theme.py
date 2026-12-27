"""Color tokens for charts. The same values drive .streamlit/config.toml and assets/styles.css.

Color carries one meaning: threat. Benign traffic is neutral gray, attacks and
severity share one vermilion ramp, and blue marks things you can act on (plus
evidence *against* an attack in explanation charts).
"""

from __future__ import annotations

from dataclasses import dataclass

import streamlit as st

HEADING_FONT = "Bahnschrift, 'DIN Alternate', 'Source Sans', sans-serif"
BODY_FONT = "'Source Sans', 'Segoe UI', sans-serif"


@dataclass(frozen=True)
class Palette:
    ground: str
    raised: str
    ink: str
    ink_soft: str
    line: str
    benign: str
    threat: tuple[str, str, str, str]  # low, medium, high, critical
    attack: str
    accent: str
    threat_scale: tuple[tuple[float, str], ...]  # zero blends into the page
    accent_scale: tuple[tuple[float, str], ...]


LIGHT = Palette(
    ground="#f7f9fa",
    raised="#ffffff",
    ink="#17212b",
    ink_soft="#566472",
    line="#d3dbe2",
    benign="#8898a8",
    threat=("#e79a8d", "#d4695a", "#b53a2e", "#7d1a15"),
    attack="#b53a2e",
    accent="#0f73a8",
    threat_scale=((0.0, "#eef2f5"), (0.02, "#f6d9d3"), (0.35, "#e79a8d"), (0.7, "#b53a2e"), (1.0, "#7d1a15")),
    accent_scale=((0.0, "#eef2f5"), (0.05, "#d5e6f0"), (0.4, "#7fb6d5"), (1.0, "#0f5f8c")),
)
DARK = Palette(
    ground="#1b242f",
    raised="#263241",
    ink="#e6ecf2",
    ink_soft="#a3b1c0",
    line="#36444f",
    benign="#66788c",
    threat=("#8f4d46", "#b8574b", "#e06a57", "#ff957f"),
    attack="#e06a57",
    accent="#3f9fd0",
    threat_scale=((0.0, "#222d3a"), (0.02, "#4b3538"), (0.35, "#8f4d46"), (0.7, "#e06a57"), (1.0, "#ff957f")),
    accent_scale=((0.0, "#222d3a"), (0.05, "#29455a"), (0.4, "#2f6f94"), (1.0, "#7cc4ea")),
)


def palette() -> Palette:
    return DARK if st.context.theme.type == "dark" else LIGHT
