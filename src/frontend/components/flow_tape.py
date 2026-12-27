"""The flow tape: one tick per classified flow, newest on the right.

Benign flows are short gray ticks. Attacks stand full height, and a burst of
attacks of one class carries its name where it starts, so it is visible and
identifiable before reading any number.
"""

from __future__ import annotations

from collections.abc import Sequence

import streamlit as st

from services.live_client import LivePrediction

from . import text

LABEL_FROM = 5  # shortest burst that carries a name
NAME_LIMIT = 18  # characters
TICK_PIXELS = 5  # as in assets/styles.css
TICKS_PER_CHARACTER = 1.6  # a name is about 8 px per character
BURST_GAP = 15  # flows between two attacks of one class that still count as the same burst


def _bursts(items: Sequence[LivePrediction]) -> dict[int, str]:
    """Map the position where each burst starts to its attack class."""
    starts: dict[int, tuple[str, int]] = {}
    latest: dict[str, tuple[int, int]] = {}  # class -> (burst start, last position)
    for position, item in enumerate(items):
        if not item.prediction.is_attack:
            continue
        name = item.prediction.predicted_class
        start, last = latest.get(name, (position, position))
        if position - last > BURST_GAP:
            start = position
        latest[name] = (start, position)
        starts[start] = (name, starts.get(start, (name, 0))[1] + 1)
    return {start: name for start, (name, size) in starts.items() if size >= LABEL_FROM}


def _labels(items: Sequence[LivePrediction]) -> dict[int, tuple[str, int]]:
    """Name markup for each burst, and the gap in pixels to leave before it so names never overlap."""
    labels: dict[int, tuple[str, int]] = {}
    shifted, free_from = 0.0, float("-inf")  # both in ticks
    for start, attack_class in sorted(_bursts(items).items()):
        name = text.clip(attack_class, NAME_LIMIT)
        width = (len(name) + 1) * TICKS_PER_CHARACTER
        at_edge = start + width > len(items)  # no room to the right, so write it to the left
        left = start + shifted + (1 - width if at_edge else 0)
        gap = max(0.0, free_from - left)
        shifted += gap
        free_from = left + gap + width
        labels[start] = (f"<b{' class="end"' if at_edge else ''}>{text.html(name)}</b>", round(gap * TICK_PIXELS))
    return labels


def _tick(item: LivePrediction, label_markup: str = "", gap: int = 0) -> str:
    prediction = item.prediction
    label = prediction.predicted_class
    if prediction.confidence is not None:
        label += f", {prediction.confidence:.0%} confidence"
    source = prediction.source_device or prediction.source_ip or "unknown source"
    title = text.html(f"{text.clock(item.at)}  {label}, from {source}")
    kind = ' class="attack"' if prediction.is_attack else ""
    space = f' style="margin-left:{gap}px"' if gap else ""
    return f'<i{kind}{space} title="{title}">{label_markup}</i>'


def markup(items: Sequence[LivePrediction], large: bool = False) -> str:
    labels = _labels(items)
    ticks = "".join(_tick(item, *labels.get(position, ())) for position, item in enumerate(items))
    attacks = sum(i.prediction.is_attack for i in items)
    summary = f"Last {len(items)} classified flows, {attacks} flagged as attacks"
    size = " ids-tape-large" if large else ""
    return f'<div class="ids-tape{size}" role="img" aria-label="{summary}">{ticks}</div>'


def show(items: Sequence[LivePrediction], large: bool = False, limit: int = 260) -> None:
    items = items[-limit:]
    if not items:
        st.html('<div class="ids-tape ids-tape-empty">Waiting for the first classified flow</div>')
        return
    st.html(
        markup(items, large)
        + '<div class="ids-tape-key"><span><i class="ids-key-benign"></i>Benign flow</span>'
        + '<span><i class="ids-key-attack"></i>Flagged as attack</span>'
        + f"<span class='ids-push'>Newest at {text.clock(items[-1].at)}</span></div>"
    )
