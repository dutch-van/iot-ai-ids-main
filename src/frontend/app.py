"""IoT IDS security dashboard.

Run from the repository root:  streamlit run src/frontend/app.py

The page files live in views/, not pages/: Streamlit runs files in a folder named
pages/ on their own, without this file, when one is the first address opened.
"""

from pathlib import Path

import streamlit as st

from components.layout import link_status

ASSETS = Path(__file__).parent / "assets"

st.set_page_config(page_title="IoT IDS", page_icon=str(ASSETS / "mark.svg"), layout="wide")
st.html(ASSETS / "styles.css")
st.logo(str(ASSETS / "logo.svg"), size="large", icon_image=str(ASSETS / "mark.svg"))

st.session_state["_theme"] = st.context.theme.type

page = st.navigation(
    {
        "Monitor": [
            st.Page("views/overview.py", title="Overview", icon=":material/monitoring:", default=True),
            st.Page("views/live_monitoring.py", title="Live monitoring", icon=":material/sensors:"),
            st.Page("views/traffic.py", title="Network traffic", icon=":material/lan:"),
        ],
        "Investigate": [
            st.Page("views/alerts.py", title="Security alerts", icon=":material/notifications:"),
            st.Page("views/incidents.py", title="Incident details", icon=":material/troubleshoot:"),
            st.Page("views/attack_analysis.py", title="Attack analysis", icon=":material/bar_chart:"),
        ],
        "Detection engine": [
            st.Page("views/model_performance.py", title="Model performance", icon=":material/fact_check:"),
            st.Page("views/explainability.py", title="Explainability", icon=":material/account_tree:"),
        ],
        "Platform": [st.Page("views/system_status.py", title="System status", icon=":material/dns:")],
    }
)
with st.sidebar:
    link_status()
page.run()
