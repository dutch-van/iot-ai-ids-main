"""Severity shown as signal bars: one to four, so it reads without color."""

from __future__ import annotations

from base64 import b64encode

from . import text
from .theme import palette

LEVELS = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def glyph(severity: str, labelled: bool = False) -> str:
    level = LEVELS.get(severity.lower(), 0)
    bars = "".join(f'<i class="{"on" if step <= level else ""}"></i>' for step in range(1, 5))
    name = text.html(text.humanize(severity))
    access = f'role="img" aria-label="{name}" title="{name}"' if labelled else 'aria-hidden="true"'
    return f'<span class="ids-sev" data-level="{level}" {access}>{bars}</span>'


def badge(severity: str) -> str:
    return f'<span class="ids-sev-badge">{glyph(severity)}{text.html(text.humanize(severity))}</span>'


def image(severity: str) -> str:
    """The same glyph as an inline SVG, for table cells."""
    colors = palette()
    level = LEVELS.get(severity.lower(), 0)
    bars = "".join(
        f'<rect x="{index * 6}" y="{14 - height}" width="4" height="{height}" rx="1" '
        f'fill="{colors.threat[level - 1] if index < level else colors.line}"/>'
        for index, height in enumerate((5, 8, 11, 14))
    )
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="56" height="48" viewBox="-3 -5 28 24">{bars}</svg>'
    return f"data:image/svg+xml;base64,{b64encode(svg.encode()).decode()}"
