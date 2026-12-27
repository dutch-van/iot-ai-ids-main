"""System status: which parts are running, and how quickly the dashboard receives data."""

from statistics import median, quantiles

import pandas as pd
import streamlit as st

from components import layout, text
from services.data import api, live, load, settings

TONES = {"ok": "ok", "degraded": "warn", "not_configured": "off", "down": "bad", "error": "bad"}
SOURCES = {"mock": "Mock API", "replay": "Replayed traffic", "live": "Live testbed"}

layout.page_header("System status", "The health of each component and the delay between detection and display.")


@st.fragment(run_every=3)
def content() -> None:
    health = load("health")
    left, right = st.columns(2, gap="large")
    with left:
        layout.section("Components", "As reported by the backend.")
        if layout.ready(health, "component health"):
            rows = "".join(
                f'<div><span>{text.html(c.name)}<br><span class="ids-meta">{text.html(c.detail or "")}</span></span>'
                f"{layout.state(TONES.get(c.status.lower(), 'warn'), text.component_status(c.status))}</div>"
                for c in health.value.components
            )
            st.html(f'<div class="ids-rows">{rows}</div>')
        layout.section("Connection")
        config = settings()
        layout.facts(
            [
                ("Backend address", config.api_url),
                ("Live feed address", config.ws_url),
                ("Data source", SOURCES.get(health.value.data_source, "Not reported") if health.value else None),
                ("Backend version", health.value.version if health.value else None),
                ("Backend running for", _duration(health.value.uptime_seconds) if health.value else None),
            ]
        )
    with right:
        live_feed()
        timings = api().timings()
        layout.section("API response time", "Measured by this dashboard over its latest requests to each endpoint.")
        if timings:
            st.dataframe(
                pd.DataFrame(
                    {
                        "Endpoint": list(timings),
                        "Median": [text.milliseconds(median(v)) for v in timings.values()],
                        "Slowest": [text.milliseconds(max(v)) for v in timings.values()],
                        "Requests": [len(v) for v in timings.values()],
                    }
                ),
                hide_index=True,
                height="content",
                key="api-timings",
            )
        else:
            layout.note("No requests completed", "Response times appear after the first successful request.")


def live_feed() -> None:
    snapshot = live()
    tone, label = layout.LINK_TEXT[snapshot.state]
    layout.section("Live feed", "Delay from the moment the backend creates an event to its arrival here.")
    st.html(layout.state(tone, label))
    delays = snapshot.delays_ms
    slow = quantiles(delays, n=20)[-1] if len(delays) >= 20 else None
    layout.readouts(
        [
            (
                "Median delay",
                text.milliseconds(median(delays) if delays else None),
                f"Over the last {len(delays)} events" if len(delays) > 1 else "Waiting for events",
            ),
            ("95th percentile", text.milliseconds(slow), "Screen refresh adds up to 1 s"),
            ("Reconnections", str(snapshot.reconnects), "Since the dashboard started"),
            ("Rejected events", str(snapshot.ignored), "Did not match the contract"),
        ],
        small=True,
        pairs=True,
    )


def _duration(seconds: float | None) -> str | None:
    if seconds is None:
        return None
    hours, minutes = int(seconds // 3600), int(seconds % 3600 // 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min" if minutes else "Less than a minute"


content()
