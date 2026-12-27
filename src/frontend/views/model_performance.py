"""Model performance: benchmark test results, kept apart from live operating statistics."""

import pandas as pd
import streamlit as st

from components import charts, columns, layout, text
from services.data import load

# Tentative thresholds from docs/research/evaluation-plan.md.
TARGETS = {
    "attack_recall": "Target at least 95%",
    "false_positive_rate": "Target at most 5%",
    "macro_f1": "Target at least 0.80",
}

layout.page_header(
    "Model performance",
    "Benchmark results come from a labelled test set. Live figures describe operation and cannot measure accuracy.",
)
benchmark_tab, live_tab = st.tabs(["Benchmark test", "Live operation"])
result = load("model_info")


def benchmark() -> None:
    model = result.value
    scores = model.benchmark
    if not scores:
        layout.note("No benchmark published", "Results appear here once the model package includes its evaluation.")
        return
    layout.readouts(
        [
            ("Accuracy", text.percent(scores.accuracy), "All classes together"),
            ("Precision", text.percent(scores.precision), "Average across classes"),
            ("Recall", text.percent(scores.recall), "Average across classes"),
            ("Macro-F1", _decimal(scores.macro_f1), TARGETS["macro_f1"]),
            ("Attack recall", text.percent(scores.attack_recall), TARGETS["attack_recall"]),
            ("False-positive rate", text.percent(scores.false_positive_rate), TARGETS["false_positive_rate"]),
        ],
        small=True,
    )
    left, right = st.columns(2, gap="large")
    with left:
        if scores.confusion_matrix:
            labels = scores.confusion_matrix.labels
            layout.section(
                "Confusion matrix",
                "Share of each true class given each prediction. The diagonal is correct; shares under 1% are left blank.",
                pd.DataFrame(scores.confusion_matrix.matrix, columns=labels).assign(**{"True class": labels})[
                    ["True class", *labels]
                ],
                key="confusion",
            )
            charts.show(
                charts.confusion(scores.confusion_matrix), "confusion", "Confusion matrix, share of each true class"
            )
    with right:
        if scores.per_class:
            layout.section("Per class", "Recall shows how many real attacks of each class were caught.")
            st.dataframe(
                pd.DataFrame(
                    {
                        "Class": [text.clip(c.name, 60) for c in scores.per_class],
                        "Recall": [columns.points(c.recall) for c in scores.per_class],
                        "Precision": [columns.points(c.precision) for c in scores.per_class],
                        "F1": [columns.points(c.f1) for c in scores.per_class],
                        "Samples": [c.support for c in scores.per_class],
                    }
                ),
                hide_index=True,
                height="content",
                key="per-class",
                column_config={
                    "Class": st.column_config.TextColumn(width=110),
                    "Recall": columns.share(width=120),
                    "Precision": columns.percent(72),
                    "F1": columns.percent(64),
                    "Samples": columns.count(72),
                },
            )
        layout.section("Model")
        layout.facts(
            [
                ("Version", model.model_version),
                ("Type", model.model_type),
                ("Task", model.classification_type),
                ("Test data", scores.dataset),
                ("Split", scores.split),
                ("Feature schema", model.feature_schema_version),
                ("Published", text.date_time(model.created_at)),
            ]
        )


def _decimal(value: float | None) -> str:
    return "Not reported" if value is None else f"{value:.2f}"


@st.fragment(run_every=5)
def operation() -> None:
    window = layout.window_picker()
    metrics = load("metrics", window=window)
    if not layout.ready(metrics, "the live statistics"):
        return
    data = metrics.value
    layout.readouts(
        [
            ("Flows classified", text.number(data.total_flows), f"In the {layout.WINDOW_PHRASE[window]}"),
            ("Median detection time", text.milliseconds(data.inference_latency_ms.median), "Per flow"),
            ("95th percentile", text.milliseconds(data.inference_latency_ms.p95), "Slowest 5% take longer"),
            (
                "Marked false positive",
                text.number(data.alerts_by_status.get("false_positive", 0)),
                "Alerts, by operators",
            ),
        ],
        small=True,
    )
    left, right = st.columns(2, gap="large")
    with left:
        layout.section(
            "Predicted classes", "What the model called each flow. There is no ground truth for live traffic."
        )
        charts.show(
            charts.ranked_bars([(c.name, c.count) for c in data.class_distribution]),
            "live-classes",
            "Flows per predicted class",
        )
    with right:
        layout.section(
            "Model confidence",
            "Predictions per confidence band. A drift towards low confidence is worth investigating.",
        )
        if data.confidence_histogram:
            bins = [b for b in data.confidence_histogram if b.lower >= 0.5 or b.count]
            charts.show(charts.confidence_histogram(bins), "live-confidence", "Predictions per confidence band")
        else:
            layout.note("Not reported", "The backend does not publish a confidence distribution yet.")


with benchmark_tab:
    if layout.ready(result, "the model information"):
        benchmark()
with live_tab:
    operation()
