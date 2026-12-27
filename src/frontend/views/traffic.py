"""Network traffic: how much is moving, over which protocols, and from which devices."""

import pandas as pd
import streamlit as st

from components import charts, columns, layout, text
from services.data import load

window = layout.page_header("Network traffic", "Volume, protocols and the devices sending the most flows.", window=True)
phrase = layout.WINDOW_PHRASE[window]
MEASURES = {"bytes": "Data", "packets": "Packets"}


@st.fragment(run_every=5)
def content() -> None:
    result = load("traffic_summary", window=window)
    if not layout.ready(result, "the traffic summary"):
        return
    traffic = result.value
    if not traffic.timeline:
        layout.note("No traffic recorded", f"The backend has no flows for the {phrase}. Check the flow collector.")
        return

    layout.readouts(
        [
            ("Data transferred", text.data_size(sum(b.bytes for b in traffic.timeline)), f"In the {phrase}"),
            ("Packets", text.number(sum(b.packets for b in traffic.timeline)), "Across all captured flows"),
            ("Protocols", str(len(traffic.protocols)), "Seen in this period"),
            (
                "Busiest source",
                text.clip(_name(traffic.top_sources[0]), 24) if traffic.top_sources else "None",
                "By number of flows",
            ),
        ],
        small=True,
    )

    layout.section(
        "Traffic volume",
        f"Totals per interval over the {phrase}.",
        pd.DataFrame(
            {
                "Start": [text.local(b.start).replace(tzinfo=None) for b in traffic.timeline],
                "Bytes": [b.bytes for b in traffic.timeline],
                "Packets": [b.packets for b in traffic.timeline],
            }
        ),
        key="traffic-volume",
    )
    measure = st.segmented_control(
        "Measure",
        list(MEASURES),
        default="bytes",
        required=True,
        format_func=MEASURES.get,
        key="traffic-measure",
        persist_state="session",
        label_visibility="collapsed",
    )
    charts.show(charts.volume(traffic.timeline, measure), "traffic-volume", f"{MEASURES[measure]} over time")

    left, right = st.columns([3, 5], gap="large")
    with left:
        layout.section("Protocols", "Flows per protocol.")
        charts.show(
            charts.ranked_bars([(p.protocol, p.flows) for p in traffic.protocols]),
            "traffic-protocols",
            "Flows per protocol",
        )
    with right:
        layout.section("Top sources", "Devices sending the most flows, and the share flagged as malicious.")
        st.dataframe(
            pd.DataFrame(
                {
                    "Device": [text.clip(_name(s), 60) for s in traffic.top_sources],
                    "Address": [text.clip(s.ip or "Not reported", 45) for s in traffic.top_sources],
                    "Flows": [s.flows for s in traffic.top_sources],
                    "Malicious": [columns.points(s.malicious / s.flows) if s.flows else 0 for s in traffic.top_sources],
                }
            ),
            hide_index=True,
            height="content",
            column_config={
                "Flows": columns.count(),
                "Malicious": columns.share(threat=True),
            },
            key="traffic-sources",
        )


def _name(source) -> str:
    return source.device_id or source.ip or "Unknown"


content()
