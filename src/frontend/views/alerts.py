"""Security alerts: filter, search, sort and open incidents."""

import math

import streamlit as st

from components import columns, layout, severity, text
from services.data import load

PAGE_SIZE = 15
SORTS = {
    "-created_at": "Newest first",
    "created_at": "Oldest first",
    "-severity": "Most severe first",
    "-confidence": "Highest confidence first",
}

layout.page_header("Security alerts", "Find an alert, then click its row to open the incident.")


def _first_page() -> None:
    st.session_state["alert-page"] = 1


model = load("model_info")
families = [c for c in (model.value.classes if model.value else []) if c.lower() != "benign"]
search, status, level, family, order = st.columns([3, 2, 2, 2, 2])
with search:
    query = st.text_input(
        "Search",
        placeholder="Device, address or alert ID",
        max_chars=100,
        key="alert-search",
        persist_state="session",
        on_change=_first_page,
    )
with status:
    statuses = st.multiselect(
        "Status",
        list(text.STATUS_LABELS),
        format_func=text.STATUS_LABELS.get,
        placeholder="Any status",
        key="alert-status",
        persist_state="session",
        on_change=_first_page,
    )
with level:
    severities = st.multiselect(
        "Severity",
        list(reversed(severity.LEVELS)),
        format_func=text.humanize,
        placeholder="Any severity",
        key="alert-severity",
        persist_state="session",
        on_change=_first_page,
    )
with family:
    chosen = st.multiselect(
        "Attack family",
        families,
        placeholder="Any family",
        key="alert-family",
        persist_state="session",
        on_change=_first_page,
    )
with order:
    sort = st.selectbox(
        "Sort by",
        list(SORTS),
        format_func=SORTS.get,
        key="alert-sort",
        persist_state="session",
        on_change=_first_page,
    )


@st.fragment(run_every=5)
def results() -> None:
    page = st.session_state.get("alert-page", 1)
    result = load(
        "alerts",
        status=tuple(statuses),
        severity=tuple(severities),
        attack_family=tuple(chosen),
        search=query or "",
        sort=sort,
        limit=PAGE_SIZE,
        offset=(page - 1) * PAGE_SIZE,
    )
    if not layout.ready(result, "the alerts"):
        return
    found = result.value
    if not found.items:
        if query or statuses or severities or chosen:
            layout.note("No alerts match these filters", "Remove a filter or search for something shorter.")
        else:
            layout.note("No alerts yet", "Alerts appear here as soon as the backend raises one.")
        return

    first = found.offset + 1
    st.html(f'<span class="ids-meta">{first} to {found.offset + len(found.items)} of {found.total} alerts</span>')
    # The key changes with the rows, so a selection can never point at a different alert after a refresh.
    selection = st.dataframe(
        layout.alert_table(found.items),
        hide_index=True,
        height="content",
        on_select="rerun",
        selection_mode="single-cell",
        key=f"alerts-{found.items[0].alert_id}-{found.items[-1].alert_id}-{found.total}",
        column_config=columns.alerts(),
        alt="Security alerts. Click a row to open the incident.",
    )
    if selection.selection.cells:
        alert = found.items[selection.selection.cells[0][0]]
        st.switch_page("views/incidents.py", query_params={"alert": alert.alert_id})
    pages = math.ceil(found.total / PAGE_SIZE)
    if pages > 1:
        st.pagination(pages, key="alert-page", persist_state="session")


results()
