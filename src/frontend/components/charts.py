"""Plotly figures. Every function takes backend data and returns a figure; none of them fetch."""

from __future__ import annotations

import random
from collections.abc import Sequence
from datetime import datetime

import plotly.graph_objects as go
import streamlit as st

from services.live_client import LiveRate
from services.schemas import (
    Alert,
    AttackBucket,
    ConfusionMatrix,
    Contribution,
    FeatureSummary,
    HistogramBin,
    TrafficBucket,
)

from . import severity, text
from .theme import BODY_FONT, palette

CONFIG = {"displayModeBar": False, "scrollZoom": False, "doubleClick": False}


def show(figure: go.Figure, key: str, alt: str) -> None:
    st.plotly_chart(figure, key=key, theme=None, config=CONFIG, alt=alt)


def _figure(height: int, **layout) -> go.Figure:
    colors = palette()
    figure = go.Figure()
    axis = {
        "gridcolor": colors.line,
        "linecolor": colors.line,
        "zerolinecolor": colors.line,
        "tickfont": {"color": colors.ink_soft, "size": 13},
        "title": {"font": {"color": colors.ink_soft, "size": 13}},
        "automargin": True,
        "ticks": "",
        "fixedrange": True,
    }
    figure.update_layout(
        height=height,
        margin={"l": 0, "r": 8, "t": 8, "b": 0},
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"family": BODY_FONT, "size": 14, "color": colors.ink},
        hoverlabel={"bgcolor": colors.raised, "bordercolor": colors.line, "font": {"color": colors.ink, "size": 14}},
        legend={"orientation": "h", "x": 0, "y": 1.02, "yanchor": "bottom", "font": {"color": colors.ink_soft}},
        dragmode=False,
        uirevision="keep",
        barcornerradius=3,
    )
    figure.update_xaxes(**axis, showgrid=False)
    figure.update_yaxes(**axis, showline=False)
    figure.update_layout(**layout)
    return figure


def _time(moment: datetime) -> datetime:
    return text.local(moment).replace(tzinfo=None)


def benign_and_malicious(timeline: Sequence[TrafficBucket], height: int = 280) -> go.Figure:
    colors = palette()
    figure = _figure(height, barmode="stack", bargap=0.3, hovermode="x unified")
    times = [_time(b.start) for b in timeline]
    for name, values, color in (
        ("Benign", [b.benign for b in timeline], colors.benign),
        ("Malicious", [b.malicious for b in timeline], colors.attack),
    ):
        figure.add_bar(x=times, y=values, name=name, marker_color=color, hovertemplate="%{y:,} flows")
    figure.update_xaxes(tickformat="%H:%M", hoverformat="%d %b, %H:%M")
    figure.update_yaxes(tickformat=",", rangemode="tozero")
    return figure


def volume(timeline: Sequence[TrafficBucket], measure: str, height: int = 280) -> go.Figure:
    colors = palette()
    figure = _figure(height, hovermode="x unified")
    values = [getattr(b, measure) for b in timeline]
    readable = [text.data_size(v) if measure == "bytes" else f"{v:,} packets" for v in values]
    figure.add_scatter(
        x=[_time(b.start) for b in timeline],
        y=values,
        customdata=readable,
        mode="lines",
        line={"color": colors.accent, "width": 2},
        fill="tozeroy",
        fillcolor=_wash(colors.accent),
        hovertemplate="%{customdata}<extra></extra>",
    )
    figure.update_xaxes(tickformat="%H:%M", hoverformat="%d %b, %H:%M")
    figure.update_yaxes(tickformat=".2~s", ticksuffix="B" if measure == "bytes" else "", rangemode="tozero")
    return figure


def _wash(color: str) -> str:
    red, green, blue = (int(color[i : i + 2], 16) for i in (1, 3, 5))
    return f"rgba({red},{green},{blue},0.12)"


def ranked_bars(
    rows: Sequence[tuple[str, float]], *, threat: bool = False, unit: str = "flows", digits: int = 0
) -> go.Figure:
    """Largest first, one color, value at the tip."""
    colors = palette()
    rows = sorted(rows, key=lambda r: r[1])
    figure = _figure(max(96, 34 * len(rows) + 12), margin={"l": 0, "r": 64, "t": 0, "b": 0})
    figure.add_bar(
        x=[value for _, value in rows],
        y=[text.plot(name) for name, _ in rows],
        orientation="h",
        width=0.5,
        marker_color=colors.attack if threat else colors.accent,
        text=[f"{value:,.{digits}f}" for _, value in rows],
        textposition="outside",
        textfont={"color": colors.ink},
        cliponaxis=False,
        hovertemplate=f"%{{y}}: %{{x:,.{digits}f}} {unit}<extra></extra>",
    )
    figure.update_xaxes(visible=False)
    figure.update_yaxes(type="category", tickfont={"color": colors.ink, "size": 14}, ticksuffix="  ", showgrid=False)
    return figure


def attack_heatmap(buckets: Sequence[AttackBucket], starts: Sequence[datetime]) -> go.Figure:
    colors = palette()
    totals: dict[str, int] = {}
    cells: dict[tuple[str, datetime], int] = {}
    for bucket in buckets:
        totals[bucket.attack_family] = totals.get(bucket.attack_family, 0) + bucket.count
        cells[bucket.attack_family, bucket.start] = bucket.count
    families = sorted(totals, key=totals.get)
    figure = _figure(34 * len(families) + 76)
    figure.add_heatmap(
        x=[_time(s) for s in starts],
        y=[text.plot(f) for f in families],
        z=[[cells.get((f, s), 0) for s in starts] for f in families],
        colorscale=[list(stop) for stop in colors.threat_scale],
        zmin=0,
        xgap=1,
        ygap=3,
        hovertemplate="%{y}, %{x|%d %b %H:%M}<br>%{z:,} flows<extra></extra>",
        colorbar={
            "thickness": 10,
            "outlinewidth": 0,
            "tickformat": ",",
            "len": 1,
            "nticks": 4,
            "tickfont": {"color": colors.ink_soft},
            "title": {"text": "Flows", "font": {"color": colors.ink_soft}},
        },
    )
    figure.update_xaxes(tickformat="%H:%M", showline=False)
    figure.update_yaxes(tickfont={"color": colors.ink, "size": 14}, showgrid=False, ticksuffix="  ")
    return figure


def incident_timeline(alerts: Sequence[Alert]) -> go.Figure:
    colors = palette()
    families = sorted({text.plot(a.attack_family) for a in alerts}, reverse=True)
    figure = _figure(34 * len(families) + 84, legend={"itemsizing": "constant"})
    for index, level in enumerate(severity.LEVELS):
        group = [a for a in alerts if a.severity.lower() == level]
        if group:
            figure.add_scatter(
                x=[_time(a.created_at) for a in group],
                y=[text.plot(a.attack_family) for a in group],
                name=text.humanize(level),
                mode="markers",
                marker={
                    "color": colors.threat[index],
                    "size": 10 + index * 2,
                    "line": {"color": colors.ground, "width": 2},
                },
                customdata=[[text.plot(a.source), text.humanize(a.status), text.plot(a.alert_id)] for a in group],
                hovertemplate=(
                    "%{y} from %{customdata[0]}<br>%{x|%d %b %H:%M:%S}<br>%{customdata[1]}, %{customdata[2]}"
                    f"<extra>{text.humanize(level)}</extra>"
                ),
            )
    figure.update_xaxes(tickformat="%H:%M")
    figure.update_yaxes(
        type="category",
        categoryorder="array",
        categoryarray=families,
        tickfont={"color": colors.ink, "size": 14},
        ticksuffix="  ",
    )
    return figure


def live_rate(rates: Sequence[LiveRate], height: int = 220) -> go.Figure:
    colors = palette()
    figure = _figure(height, hovermode="x unified")
    times = [_time(r.at) for r in rates]
    for name, values, color in (
        ("All flows", [r.rate.flows_per_second for r in rates], colors.benign),
        ("Flagged as attack", [r.rate.malicious_per_second for r in rates], colors.attack),
    ):
        figure.add_scatter(
            x=times,
            y=values,
            name=name,
            mode="lines",
            line={"color": color, "width": 2},
            hovertemplate="%{y:.0f} per second",
        )
    figure.update_xaxes(tickformat="%H:%M:%S", nticks=6)
    figure.update_yaxes(rangemode="tozero", nticks=5)
    return figure


def confusion(matrix: ConfusionMatrix) -> go.Figure:
    colors = palette()
    labels = [text.plot(label) for label in matrix.labels]
    shares = [[count / (sum(row) or 1) for count in row] for row in matrix.matrix]
    figure = _figure(56 + 44 * len(labels), margin={"l": 0, "r": 8, "t": 8, "b": 0})
    figure.add_heatmap(
        x=labels,
        y=labels,
        z=shares,
        zmin=0,
        zmax=1,
        customdata=matrix.matrix,
        colorscale=[list(stop) for stop in colors.accent_scale],
        xgap=2,
        ygap=2,
        showscale=False,
        hovertemplate="True class %{y}<br>Predicted %{x}<br>%{customdata:,} samples, %{z:.1%} of the true class<extra></extra>",
    )
    dark_theme = colors.ground == "#1b242f"
    for row, name in enumerate(labels):
        for column, predicted in enumerate(labels):
            share = shares[row][column]
            if share >= 0.01:
                on_strong = share > 0.5
                ink = ("#10181f" if dark_theme else "#ffffff") if on_strong else colors.ink
                figure.add_annotation(
                    x=predicted, y=name, text=f"{share:.0%}", showarrow=False, font={"color": ink, "size": 13}
                )
    figure.update_xaxes(title_text="Predicted class", title_standoff=12, showline=False, tickangle=-35)
    figure.update_yaxes(title_text="True class", title_standoff=12, autorange="reversed", showgrid=False)
    return figure


def contributions(items: Sequence[Contribution], height_per_row: int = 32) -> go.Figure:
    """Signed SHAP values: right pushes towards the attack class, left towards benign."""
    colors = palette()
    items = sorted(items, key=lambda c: abs(c.shap_value))
    low = min(0.0, *(c.shap_value for c in items))
    high = max(0.0, *(c.shap_value for c in items))
    room = (high - low or 1.0) * 0.18  # space for the value labels at both ends
    figure = _figure(height_per_row * len(items) + 56, margin={"l": 0, "r": 40, "t": 0, "b": 0})
    figure.add_bar(
        x=[c.shap_value for c in items],
        y=[text.plot(c.feature) for c in items],
        orientation="h",
        width=0.5,
        marker_color=[colors.attack if c.shap_value > 0 else colors.accent for c in items],
        text=[f"{c.shap_value:+.2f}" for c in items],
        textposition="outside",
        textfont={"color": colors.ink},
        cliponaxis=False,
        customdata=[[text.feature_value(c.value), text.feature_value(c.benign_reference)] for c in items],
        hovertemplate="%{y}: %{x:+.3f}<br>Value %{customdata[0]}, typical benign %{customdata[1]}<extra></extra>",
    )
    figure.update_xaxes(
        title_text="SHAP value (left: towards benign, right: towards attack)",
        title_standoff=12,
        range=[low - room if low < 0 else 0, high + room],
        zeroline=True,
        showline=False,
    )
    figure.update_yaxes(type="category", tickfont={"color": colors.ink, "size": 14}, ticksuffix="  ", showgrid=False)
    return figure


def shap_summary(features: Sequence[FeatureSummary]) -> go.Figure:
    colors = palette()
    features = list(reversed(features))
    jitter = random.Random(3)  # vertical spread only, so overlapping points stay visible
    figure = _figure(38 * len(features) + 60, margin={"l": 0, "r": 8, "t": 0, "b": 0})
    figure.add_scatter(
        x=[p.shap_value for f in features for p in f.points],
        y=[row + jitter.uniform(-0.28, 0.28) for row, f in enumerate(features) for _ in f.points],
        mode="markers",
        marker={
            "color": [p.feature_level for f in features for p in f.points],
            "colorscale": [[0, colors.line], [1, colors.accent]],
            "cmin": 0,
            "cmax": 1,
            "size": 7,
            "colorbar": {
                "thickness": 10,
                "outlinewidth": 0,
                "tickvals": [0, 1],
                "ticktext": ["Low", "High"],
                "tickfont": {"color": colors.ink_soft},
                "title": {"text": "Feature value", "font": {"color": colors.ink_soft}},
            },
        },
        customdata=[text.plot(f.feature) for f in features for _ in f.points],
        hovertemplate="%{customdata}<br>SHAP %{x:+.3f}<extra></extra>",
    )
    figure.update_xaxes(
        title_text="SHAP value (left: towards benign, right: towards attack)",
        title_standoff=12,
        zeroline=True,
        showline=False,
    )
    figure.update_yaxes(
        tickvals=list(range(len(features))),
        ticktext=[text.plot(f.feature) for f in features],
        tickfont={"color": colors.ink, "size": 14},
        ticksuffix="  ",
        zeroline=False,
    )
    return figure


def confidence_histogram(bins: Sequence[HistogramBin]) -> go.Figure:
    colors = palette()
    figure = _figure(240, bargap=0.08)
    figure.add_bar(
        x=[f"{b.lower:.0%} to {b.upper:.0%}" for b in bins],
        y=[b.count for b in bins],
        marker_color=colors.accent,
        hovertemplate="%{x}: %{y:,} flows<extra></extra>",
    )
    figure.update_xaxes(tickangle=0)
    figure.update_yaxes(tickformat=",")
    return figure
