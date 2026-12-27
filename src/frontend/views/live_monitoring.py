"""Live monitoring: every classified flow as it arrives over the WebSocket."""

import pandas as pd
import streamlit as st

from components import charts, columns, flow_tape, layout, text
from services.data import live
from services.live_client import LinkState

layout.page_header("Live monitoring", "Each classified flow as it arrives. Pause to inspect a burst without losing it.")

HELP = {
    LinkState.CONNECTING: "Connecting to the live feed. Events appear as soon as the connection opens.",
    LinkState.RECONNECTING: (
        "The live feed is disconnected. Retrying automatically. "
        "Flows classified in the meantime are not replayed here, but their alerts are kept by the backend."
    ),
    LinkState.STOPPED: "The live feed has stopped. Restart the dashboard to reconnect.",
}

with st.container(horizontal=True, vertical_alignment="center"):
    paused = st.toggle("Pause", key="live-paused")
    attacks_only = st.toggle("Show attacks only", key="live-attacks-only", persist_state="session")


@st.fragment(run_every=None if paused else 1)
def feed() -> None:
    if not paused or "live-frozen" not in st.session_state:
        st.session_state["live-frozen"] = live()
    snapshot = st.session_state["live-frozen"]
    state = live().state
    if state in HELP:
        st.warning(HELP[state], icon=":material/link_off:")

    items = [i for i in snapshot.predictions if i.prediction.is_attack or not attacks_only]
    flow_tape.show(items, large=True)

    left, right = st.columns([3, 2], gap="large")
    with left:
        layout.section("Latest predictions", "Newest first. The model's class and confidence for each flow.")
        if items:
            recent = items[:-13:-1]
            st.dataframe(
                pd.DataFrame(
                    {
                        "Time": [text.clock(i.at) for i in recent],
                        "Class": [text.clip(i.prediction.predicted_class, 60) for i in recent],
                        "Confidence": [columns.points(i.prediction.confidence) for i in recent],
                        "Source": [
                            text.clip(i.prediction.source_device or i.prediction.source_ip or "", 60) for i in recent
                        ],
                        "Target": [
                            text.clip(i.prediction.dest_device or i.prediction.dest_ip or "", 60) for i in recent
                        ],
                        "Protocol": [text.clip(i.prediction.protocol or "", 20) for i in recent],
                    }
                ),
                hide_index=True,
                height="content",
                column_config={"Class": st.column_config.TextColumn(width=120), "Confidence": columns.percent()},
                key="live-predictions",
            )
        else:
            layout.note("Nothing to show yet", "No flows match. Attacks appear here as soon as one is flagged.")
    with right:
        layout.section("Flow rate", "Flows per second, as reported by the backend.")
        rates = snapshot.rates[-180:]
        if rates:
            now = rates[-1].rate
            layout.readouts(
                [
                    ("All flows", f"{now.flows_per_second:.0f}/s", "", "benign"),
                    ("Attacks", f"{now.malicious_per_second:.0f}/s", "", "attack"),
                ],
                small=True,
                pairs=True,
            )
            charts.show(charts.live_rate(rates), "live-rate", "Flows per second over the last three minutes")
        else:
            layout.note("Waiting for data", "The first rate arrives within a second or two of connecting.")
        layout.section("Alerts since the dashboard started")
        if snapshot.alerts:
            layout.alert_list(snapshot.alerts[:5], "live-alert")
        else:
            layout.note("No new alerts", "New alerts appear here the moment they are raised.")


feed()
