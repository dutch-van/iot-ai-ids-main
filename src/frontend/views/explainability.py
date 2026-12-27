"""Explainability: what drives the model overall, and behind one selected alert."""

import pandas as pd
import streamlit as st

from components import charts, layout, severity, text
from services.data import load

layout.page_header(
    "Explainability",
    "Which traffic features drive the model. Every value is computed by the detection engine and shown unchanged.",
)
overall, single = st.tabs(["Model overall", "One alert"])


def model_level() -> None:
    result = load("model_info")
    if not layout.ready(result, "the model explanation"):
        return
    explanation = result.value.explainability
    if not explanation or not explanation.global_importance:
        layout.note("No explanation published", "Feature importance appears here once the model package includes it.")
        return
    left, right = st.columns([2, 3], gap="large")
    with left:
        layout.section("Most influential features", "Average strength of each feature's effect, in either direction.")
        charts.show(
            charts.ranked_bars(
                [(f.feature, f.importance) for f in explanation.global_importance], unit="mean |SHAP|", digits=2
            ),
            "global-importance",
            "Mean absolute SHAP value per feature",
        )
    with right:
        if explanation.summary:
            layout.section(
                "How feature values change the decision",
                "One dot per sampled flow. Blue dots had a high value for that feature.",
            )
            charts.show(
                charts.shap_summary(explanation.summary), "shap-summary", "SHAP value per sampled flow and feature"
            )
    if explanation.method:
        st.html(f'<span class="ids-meta">Method: {text.html(explanation.method)}</span>')


def alert_level() -> None:
    recent = load("alerts", limit=50)
    if not layout.ready(recent, "the alerts"):
        return
    if not recent.value.items:
        layout.note("No alerts to explain", "Explanations are available once the backend raises an alert.")
        return
    options = {a.alert_id: a for a in recent.value.items}
    chosen = st.selectbox(
        "Alert",
        list(options),
        format_func=lambda i: (
            f"{options[i].attack_family} from {options[i].source}, {text.clock(options[i].created_at)}"
            if i in options
            else i
        ),
        key="explained-alert",
    )
    result = load("alert", alert_id=chosen)
    if not layout.ready(result, "this explanation"):
        return
    alert = result.value
    if not alert.explanation or not alert.explanation.contributions:
        layout.note("No explanation available", "The backend did not return feature contributions for this alert.")
        return
    items = sorted(alert.explanation.contributions, key=lambda c: abs(c.shap_value), reverse=True)[:10]
    st.html(
        f'<p class="ids-incident ids-meta">{severity.badge(alert.severity)} &nbsp; Predicted {text.html(alert.attack_family)}'
        f" with {text.percent(alert.confidence)} confidence</p>"
    )
    left, right = st.columns([5, 4], gap="large")
    with left:
        layout.section("Contribution of each feature")
        charts.show(charts.contributions(items), "alert-contributions", "Signed contribution of each feature")
    with right:
        layout.section("Compared with ordinary traffic", "This flow's values beside those of a typical benign flow.")
        st.dataframe(
            pd.DataFrame(
                {
                    "Feature": [text.clip(c.feature, 60) for c in items],
                    "This flow": [text.feature_value(c.value) for c in items],
                    "Typical benign": [text.feature_value(c.benign_reference) for c in items],
                }
            ),
            hide_index=True,
            height="content",
            key="feature-comparison",
        )
    st.page_link("views/incidents.py", label="Open this incident", query_params={"alert": alert.alert_id})


with overall:
    model_level()
with single:
    alert_level()
