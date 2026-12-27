"""Incident details: everything known about one alert, why it was raised, and what to do with it."""

import pandas as pd
import streamlit as st

from components import charts, layout, operator, severity, text
from services.data import load

alert_id = st.query_params.get("alert", "")


def picker() -> None:
    layout.page_header("Incident details", "Choose an alert to see its evidence and history.")
    recent = load("alerts", status=("new", "acknowledged"), sort="-severity", limit=10)
    if layout.ready(recent, "the open alerts"):
        if recent.value.items:
            layout.section("Open alerts, most severe first")
            layout.alert_list(recent.value.items, "pick")
        else:
            layout.note("No open alerts", "Everything has been resolved. Past incidents are under Security alerts.")
    st.page_link("views/alerts.py", label="Search all alerts")


def incident() -> None:
    layout.source_strip()
    st.page_link("views/alerts.py", label="Back to alerts", icon=":material/arrow_back:")
    result = load("alert", alert_id=alert_id)
    if result.error and result.error.status == 404:
        layout.note("This alert does not exist", "It may have been removed, or the link is incomplete.")
        return
    if not layout.ready(result, "this incident"):
        return
    alert = result.value
    st.html(
        f'<div class="ids-incident"><h1>{text.html(alert.attack_family)} from {text.html(alert.source)}</h1>'
        f"<p>{severity.badge(alert.severity)}<span>{text.html(text.humanize(alert.status))}</span>"
        f"<span>Detected {text.date_time(alert.created_at)}</span></p></div>"
    )
    if alert.description:
        st.text(text.clip(alert.description, 1000))
    operator.incident_actions(alert)

    left, right = st.columns([5, 3], gap="large")
    with left:
        why(alert)
        flow(alert)
    with right:
        details(alert)
        history(alert)


def why(alert) -> None:
    explanation = alert.explanation
    if not explanation or not explanation.contributions:
        layout.section("Why it was flagged")
        layout.note("No explanation available", "The backend did not return feature contributions for this alert.")
        return
    top = sorted(explanation.contributions, key=lambda c: abs(c.shap_value), reverse=True)[:10]
    layout.section(
        "Why it was flagged",
        "How much each traffic feature pushed the model towards or away from this class.",
        pd.DataFrame(
            {
                "Feature": [text.clip(c.feature, 60) for c in top],
                "Value": [text.feature_value(c.value) for c in top],
                "Typical benign": [text.feature_value(c.benign_reference) for c in top],
                "SHAP": [c.shap_value for c in top],
            }
        ),
        key="incident-why",
    )
    charts.show(charts.contributions(top), "incident-why", "Signed contribution of each feature to this prediction")
    if explanation.method:
        st.html(f'<span class="ids-meta">Method: {text.html(explanation.method)}</span>')


def flow(alert) -> None:
    layout.section("Network flow", "The flow record that triggered the prediction.")
    if not alert.flow:
        layout.facts([("Flow ID", alert.flow_id), ("Source", alert.source_ip), ("Target", alert.dest_ip)])
        return
    record = alert.flow
    layout.facts(
        [
            ("Source", _endpoint(record.source)),
            ("Target", _endpoint(record.destination)),
            ("Protocol", record.protocol),
            ("Observed", text.date_time(record.timestamp)),
            ("Flow ID", record.flow_id),
            ("Feature schema", record.schema_version),
        ]
    )


def _endpoint(endpoint) -> str:
    address = f"{endpoint.ip or ''}{f':{endpoint.port}' if endpoint.port else ''}"
    return " at ".join(part for part in (endpoint.device_id, address) if part)


def details(alert) -> None:
    prediction = alert.prediction
    layout.section("Detection")
    layout.facts(
        [
            ("Attack category", alert.attack_family),
            ("Predicted class", prediction.predicted_class if prediction else None),
            ("Model confidence", text.percent(prediction.confidence if prediction else alert.confidence)),
            ("Detection time", text.milliseconds(prediction.inference_latency_ms if prediction else None)),
            ("Model version", alert.model_version),
            ("Alert ID", alert.alert_id),
            ("Prediction ID", alert.prediction_id),
        ]
    )


def history(alert) -> None:
    layout.section("History")
    if not alert.history:
        layout.note("No history recorded", "Status changes will be listed here.")
        return
    entries = "".join(
        f"<li><b>{text.html(text.humanize(e.status))}</b>"
        f'<div class="ids-meta">{text.date_time(e.at)}{f", by {text.html(e.by)}" if e.by else ""}</div>'
        f"{f'<div>{text.html(e.note)}</div>' if e.note else ''}</li>"
        for e in alert.history
    )
    st.html(f'<ol class="ids-history">{entries}</ol>')


if alert_id:
    incident()
else:
    picker()
