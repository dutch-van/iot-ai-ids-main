"""Operator access for actions that change an incident.

The key lives in this browser session's memory only and is sent with each
change. Hiding or showing a button is never treated as permission: the backend
checks the key every time, and a refusal is shown as such.
"""

from __future__ import annotations

import streamlit as st

from services.api_client import ApiError
from services.data import change_status
from services.schemas import AlertDetail

_KEY = "_operator_key"
_PROBLEM = "_operator_problem"
# status -> [(button label, new status, confirmation)]
ACTIONS = {
    "new": [
        ("Acknowledge", "acknowledged", "Alert acknowledged"),
        ("Resolve", "resolved", "Alert resolved"),
        ("Mark as false positive", "false_positive", "Alert marked as false positive"),
    ],
    "acknowledged": [
        ("Resolve", "resolved", "Alert resolved"),
        ("Mark as false positive", "false_positive", "Alert marked as false positive"),
    ],
    "resolved": [("Reopen", "new", "Alert reopened")],
    "false_positive": [("Reopen", "new", "Alert reopened")],
}


def _unlock() -> None:
    with st.popover("Unlock actions", icon=":material/lock:"), st.form("operator-key", border=False):
        st.write("Enter your operator key to change this alert. It is kept until you close this tab.")
        key = st.text_input("Operator key", type="password", autocomplete="off")
        if st.form_submit_button("Unlock actions", type="primary") and key.strip():
            st.session_state[_KEY] = key.strip()
            st.rerun()


def _lock() -> None:
    st.session_state.pop(_KEY, None)


def incident_actions(alert: AlertDetail) -> None:
    if problem := st.session_state.pop(_PROBLEM, None):
        st.error(problem, icon=":material/block:")
    if _KEY not in st.session_state:
        _unlock()
        return
    note = st.text_input(
        "Note for the incident history (optional)", max_chars=500, key=f"note-{alert.alert_id}-{alert.status}"
    )
    chosen = None
    with st.container(horizontal=True):
        for index, action in enumerate(ACTIONS.get(alert.status, [])):
            if st.button(action[0], type="primary" if index == 0 else "secondary", key=f"set-{action[1]}"):
                chosen = action
        st.button("Lock actions", type="tertiary", icon=":material/lock_open:", on_click=_lock)
    if chosen:
        _, status, done = chosen
        _apply(alert.alert_id, status, note, done)


def _apply(alert_id: str, status: str, note: str, done: str) -> None:
    """Send the change, then redraw the page so it always shows the backend's current state."""
    try:
        change_status(alert_id, status, st.session_state[_KEY], note)
    except ApiError as error:
        if error.status in (401, 403):
            _lock()
            problem = "The backend did not accept this operator key, so nothing changed. Unlock actions and try again."
        else:
            problem = f"The alert was not changed. {error.message} {error.hint}"
        st.session_state[_PROBLEM] = problem
    else:
        st.toast(done, icon=":material/check:")
    st.rerun()
