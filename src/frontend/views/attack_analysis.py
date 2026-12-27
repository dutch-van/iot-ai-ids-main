"""Attack analysis: which attacks, how often, when, and how well the model detects each."""

from datetime import UTC, datetime, timedelta

import pandas as pd
import streamlit as st

from components import charts, columns, layout, text
from services.data import load

window = layout.page_header("Attack analysis", "Which attacks were detected, how often, and when.", window=True)
phrase = layout.WINDOW_PHRASE[window]
LENGTH = {"15m": 15, "1h": 60, "6h": 360, "24h": 1440}


@st.fragment(run_every=5)
def content() -> None:
    metrics, traffic = load("metrics", window=window), load("traffic_summary", window=window)
    if not layout.ready(metrics, "the classification totals"):
        return
    classes = [(c.name, c.count) for c in metrics.value.class_distribution]
    attacks = [c for c in classes if c[0].lower() != "benign"]
    if not attacks:
        layout.note(
            "No attacks detected", f"Every flow in the {phrase} was classified as benign. Try a longer time range."
        )
        return

    left, right = st.columns(2, gap="large")
    with left:
        layout.section("Attack families", f"Flagged flows per family, {phrase}.")
        charts.show(charts.ranked_bars(attacks, threat=True), "attack-families", "Flagged flows per attack family")
    with right:
        if traffic.value:
            buckets = traffic.value.timeline
            layout.section(
                "Benign and malicious flows",
                "Attack bursts against normal traffic.",
                pd.DataFrame(
                    {
                        "Start": [text.local(b.start).replace(tzinfo=None) for b in buckets],
                        "Benign": [b.benign for b in buckets],
                        "Malicious": [b.malicious for b in buckets],
                    }
                ),
                key="attack-split",
            )
            charts.show(
                charts.benign_and_malicious(buckets, 250), "attack-split", "Benign and malicious flows over time"
            )

    if layout.ready(traffic, "attack frequency") and traffic.value.attack_timeline:
        frequency = traffic.value.attack_timeline
        layout.section(
            "Attack frequency",
            "Stronger color means more flagged flows in that interval.",
            pd.DataFrame(
                {
                    "Start": [text.local(b.start).replace(tzinfo=None) for b in frequency],
                    "Family": [text.clip(b.attack_family, 60) for b in frequency],
                    "Flows": [b.count for b in frequency],
                }
            ),
            key="attack-frequency",
        )
        charts.show(
            charts.attack_heatmap(frequency, [b.start for b in traffic.value.timeline]),
            "attack-frequency",
            "Flagged flows per attack family and interval",
        )

    # Rounded to the minute so repeated refreshes share one cached request.
    since = datetime.now(UTC).replace(second=0, microsecond=0) - timedelta(minutes=LENGTH[window])
    alerts = load("alerts", since=since, limit=200)
    if layout.ready(alerts, "the incident timeline"):
        page = alerts.value
        layout.section(
            "Security incidents",
            f"The latest {len(page.items)} of {page.total} alerts. Larger, stronger marks are more severe."
            if page.total > len(page.items)
            else "One mark per alert. Larger, stronger marks are more severe.",
            layout.alert_table(page.items),
            key="attack-incidents",
            formats=columns.alerts(),
        )
        if page.items:
            charts.show(
                charts.incident_timeline(page.items),
                "attack-incidents",
                "Alerts over time by attack family and severity",
            )
        else:
            layout.note("No alerts raised", f"Nothing in the {phrase} crossed the alert rules.")

    model = load("model_info")
    if model.value and model.value.benchmark and model.value.benchmark.per_class:
        layout.section(
            "How well each class is detected",
            "Benchmark test results for the current model, not live traffic. Low recall means missed attacks.",
        )
        per_class_table(model.value.benchmark.per_class)


def per_class_table(rows) -> None:
    st.dataframe(
        pd.DataFrame(
            {
                "Class": [text.clip(r.name, 60) for r in rows],
                "Recall": [columns.points(r.recall) for r in rows],
                "Precision": [columns.points(r.precision) for r in rows],
                "F1": [columns.points(r.f1) for r in rows],
            }
        ),
        hide_index=True,
        height="content",
        column_config={"Recall": columns.share(), "Precision": columns.share(), "F1": columns.share()},
        key="attack-per-class",
    )


content()
