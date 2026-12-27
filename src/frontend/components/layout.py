"""Page furniture shared by every screen."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Any

import pandas as pd
import streamlit as st

from services.data import Loaded, live, load
from services.live_client import LinkState
from services.schemas import Alert

from . import severity, text
from .columns import points

WINDOWS = {"15m": "15 min", "1h": "1 hour", "6h": "6 hours", "24h": "24 hours"}
WINDOW_PHRASE = {"15m": "last 15 minutes", "1h": "last hour", "6h": "last 6 hours", "24h": "last 24 hours"}
SOURCE_NOTES = {
    "mock": (
        "Sample data",
        "The mock API invents these records. Treat every figure as a placeholder, not a measurement.",
    ),
    "replay": ("Replay", "The backend is replaying recorded traffic. This is not live attack detection."),
}
LINK_TEXT = {
    LinkState.LIVE: ("ok", "Live feed connected"),
    LinkState.CONNECTING: ("warn", "Connecting to live feed"),
    LinkState.RECONNECTING: ("bad", "Live feed lost, reconnecting"),
    LinkState.STOPPED: ("bad", "Live feed stopped"),
}


def page_header(title: str, lead: str, window: bool = False) -> str:
    """Title, one-sentence purpose, data-source strip and (optionally) the shared time range."""
    source_strip()
    with st.container(horizontal=True, vertical_alignment="bottom", gap="medium"):
        st.html(f'<div class="ids-page"><h1>{text.html(title)}</h1><p>{text.html(lead)}</p></div>')
        return window_picker() if window else "1h"


def window_picker() -> str:
    return st.segmented_control(
        "Time range",
        list(WINDOWS),
        default="1h",
        required=True,
        format_func=WINDOWS.get,
        key="window",
        persist_state="session",
        label_visibility="collapsed",
    )


def source_strip() -> None:
    health = load("health")
    source = health.value.data_source if health.value else None
    if source in SOURCE_NOTES:
        name, note = SOURCE_NOTES[source]
        st.html(f'<div class="ids-source"><b>{name}</b><span>{note}</span></div>')


def section(
    title: str, note: str = "", table: pd.DataFrame | None = None, key: str | None = None, formats: dict | None = None
) -> None:
    """Section heading. Charts pass their data as a table so no value needs a mouse to read."""
    body = f'<div class="ids-section"><h2>{text.html(title)}</h2>{f"<p>{text.html(note)}</p>" if note else ""}</div>'
    if table is None:
        st.html(body)
        return
    with st.container(horizontal=True, wrap=False, vertical_alignment="bottom", key=f"head-{key or title}"):
        st.html(body)
        with st.popover("Table", type="tertiary", key=f"table-{key or title}"):
            st.dataframe(table, hide_index=True, column_config=formats)


def readouts(
    items: Iterable[tuple[str, str, str] | tuple[str, str, str, str]], small: bool = False, pairs: bool = False
) -> None:
    """Figures as (label, value, note[, key]) where key is 'benign' or 'attack' for a matching tick.

    pairs=True lays them out two by two, for half-width columns.
    """
    size = " small" if small else ""
    cells = []
    for label, value, note, *mark in items:
        tick = f'<i class="ids-key-{mark[0]}"></i>' if mark else ""
        cells.append(
            f'<div><dt>{tick}{text.html(label)}</dt><dd class="v{size}">{text.html(value)}</dd>'
            f'<dd class="n">{text.html(note)}</dd></div>'
        )
    st.html(f'<dl class="ids-readouts{" ids-pairs" if pairs else ""}">{"".join(cells)}</dl>')


def facts(rows: Sequence[tuple[str, Any]]) -> None:
    body = "".join(
        f"<div><dt>{text.html(label)}</dt><dd>{text.html('Not reported' if value in (None, '') else value)}</dd></div>"
        for label, value in rows
    )
    st.html(f'<dl class="ids-rows">{body}</dl>')


def state(tone: str, label: str) -> str:
    return f'<span class="ids-state" data-tone="{tone}">{text.html(label)}</span>'


def note(title: str, body: str) -> None:
    """An empty state: what is missing and what happens next."""
    st.html(f'<div class="ids-note"><b>{text.html(title)}</b>{text.html(body)}</div>')


def ready(result: Loaded, subject: str) -> bool:
    """Report a failed request. Returns True when there is something to draw."""
    if result.error and result.value is not None:
        st.warning(
            f"{result.error.message} Showing {subject} from {text.clock(result.loaded_at)}.",
            icon=":material/history:",
        )
    elif result.error:
        st.error(f"Could not load {subject}. {result.error.message} {result.error.hint}", icon=":material/cloud_off:")
    return result.value is not None


def alert_list(alerts: Sequence[Alert], key: str) -> None:
    """Compact alert rows. Each title opens its incident."""
    for alert in alerts:
        with st.container(
            horizontal=True, wrap=False, vertical_alignment="center", gap="small", key=f"{key}-{alert.alert_id}"
        ):
            st.html(severity.glyph(alert.severity, labelled=True), width=24)
            st.page_link(
                "views/incidents.py",
                label=text.markdown(alert.attack_family),
                query_params={"alert": alert.alert_id},
                width="stretch",
            )
            st.html(
                f'<span class="ids-meta">{text.html(alert.source)}, {text.ago(alert.created_at)}</span>',
                width="content",
            )


def alert_table(alerts: Sequence[Alert]) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "Level": [severity.image(a.severity) for a in alerts],
            "Severity": [text.humanize(a.severity) for a in alerts],
            "Attack": [text.clip(a.attack_family, 60) for a in alerts],
            "Source": [text.clip(a.source, 60) for a in alerts],
            "Target": [text.clip(a.destination, 60) for a in alerts],
            "Confidence": [points(a.confidence) for a in alerts],
            "Status": [text.humanize(a.status) for a in alerts],
            "Detected": [text.local(a.created_at).replace(tzinfo=None) for a in alerts],
            "Alert ID": [text.clip(a.alert_id, 60) for a in alerts],
        }
    )


@st.fragment(run_every=2)
def link_status() -> None:
    """Connection state, shown in the sidebar on every page.

    It also notices a light/dark switch. Streamlit does not rerun the app for one,
    and charts would otherwise keep the old theme's colors until the next click.
    """
    if st.session_state.setdefault("_theme", st.context.theme.type) != st.context.theme.type:
        st.session_state["_theme"] = st.context.theme.type
        st.rerun()
    snapshot = live()
    tone, label = LINK_TEXT[snapshot.state]
    last = f"Last event {text.clock(snapshot.last_event_at)}" if snapshot.last_event_at else "No events received yet"
    st.html(f'{state(tone, label)}<div class="ids-meta">{last}</div>')
