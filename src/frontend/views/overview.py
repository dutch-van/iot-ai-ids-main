"""Overview: is anything wrong right now, and where should the operator look first?"""

import pandas as pd
import streamlit as st

from components import charts, flow_tape, layout, severity, text
from services.data import live, load

window = layout.page_header("Overview", "What the detector is seeing now, and what needs attention.", window=True)
phrase = layout.WINDOW_PHRASE[window]


@st.fragment(run_every=1)
def tape() -> None:
    flow_tape.show(live().predictions)


@st.fragment(run_every=5)
def summary() -> None:
    metrics = load("metrics", window=window)
    if not layout.ready(metrics, "the traffic totals"):
        return
    data = metrics.value
    share = data.malicious_flows / data.total_flows if data.total_flows else 0
    layout.readouts(
        [
            ("Flows monitored", text.number(data.total_flows), f"In the {phrase}"),
            ("Benign", text.number(data.benign_flows), "Classified as normal", "benign"),
            ("Malicious", text.number(data.malicious_flows), f"{share:.1%} of monitored flows", "attack"),
            ("Open alerts", text.number(data.open_alerts), f"{text.number(data.total_alerts)} raised in total"),
            ("Detection time", text.milliseconds(data.inference_latency_ms.median), "Median per flow"),
        ]
    )


@st.fragment(run_every=5)
def details() -> None:
    left, right = st.columns([3, 2], gap="large")
    with left:
        traffic = load("traffic_summary", window=window)
        if layout.ready(traffic, "traffic over time"):
            buckets = traffic.value.timeline
            layout.section(
                "Benign and malicious flows",
                f"Classified flows over the {phrase}.",
                pd.DataFrame(
                    {
                        "Start": [text.local(b.start).replace(tzinfo=None) for b in buckets],
                        "Benign": [b.benign for b in buckets],
                        "Malicious": [b.malicious for b in buckets],
                    }
                ),
                key="overview-traffic",
            )
            charts.show(
                charts.benign_and_malicious(buckets), "overview-timeline", "Benign and malicious flows over time"
            )
        metrics = load("metrics", window=window)
        if metrics.value:
            attacks = [(c.name, c.count) for c in metrics.value.class_distribution if c.name.lower() != "benign"]
            layout.section("Attack families", f"Flows flagged as attacks in the {phrase}.")
            if attacks:
                charts.show(
                    charts.ranked_bars(attacks, threat=True), "overview-families", "Flagged flows per attack family"
                )
            else:
                layout.note("No attacks detected", "Every flow in this period was classified as benign.")
    with right:
        if metrics.value:
            layout.section("Open alerts by severity", "New or acknowledged, not yet resolved.")
            counts = metrics.value.open_alerts_by_severity
            rows = "".join(
                f"<div>{severity.badge(level)}<b>{counts.get(level, 0)}</b></div>"
                for level in reversed(severity.LEVELS)
            )
            st.html(f'<div class="ids-rows">{rows}</div>')
        layout.section("Latest alerts")
        alerts = load("alerts", limit=6)
        if layout.ready(alerts, "the latest alerts"):
            if alerts.value.items:
                layout.alert_list(alerts.value.items, "overview-alert")
                st.page_link("views/alerts.py", label="View all alerts")
            else:
                layout.note("No alerts yet", "Alerts appear here as soon as the backend raises one.")
        layout.section("Backend and model")
        platform_status()


def platform_status() -> None:
    health, model = load("health"), load("model_info")
    rows = []
    if health.value and not health.error:
        rows.append(
            (
                "Backend",
                layout.state(
                    "ok" if health.value.status == "ok" else "warn", text.component_status(health.value.status)
                ),
            )
        )
    else:
        rows.append(("Backend", layout.state("bad", "Not reachable")))
    if model.value and not model.error:
        rows.append(("Model version", text.html(model.value.model_version)))
        rows.append(("Classification", text.html(model.value.classification_type or "Not reported")))
    else:
        rows.append(("Model", layout.state("bad", "No information")))
    body = "".join(f"<div><dt>{name}</dt><dd>{value}</dd></div>" for name, value in rows)
    st.html(f'<dl class="ids-rows">{body}</dl>')


tape()
summary()
details()
