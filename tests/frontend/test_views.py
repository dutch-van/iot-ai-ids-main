"""Runs every page headlessly against the mock API."""

from __future__ import annotations

import pytest
import streamlit as st
from conftest import FRONTEND, OPERATOR_KEY, free_port
from streamlit.testing.v1 import AppTest

from services.api_client import ApiClient

VIEWS = sorted(path.name for path in (FRONTEND / "views").glob("*.py"))


@pytest.fixture
def open_view(monkeypatch):
    def run(name: str, url: str, **query) -> AppTest:
        monkeypatch.setenv("IDS_API_URL", url)
        st.cache_resource.clear()
        app = AppTest.from_file(str(FRONTEND / "app.py"), default_timeout=30)
        for key, value in query.items():
            app.query_params[key] = value
        return app.switch_page(f"views/{name}").run()

    yield run
    st.cache_resource.clear()


def everything(app: AppTest) -> str:
    return " ".join(str(getattr(element, "proto", "")) for element in app.main)


@pytest.mark.parametrize("name", VIEWS)
def test_view_renders_with_a_working_backend(open_view, backend, name):
    app = open_view(name, backend)
    assert not app.exception
    assert not app.error
    assert "Sample data" in everything(app), "placeholder figures must be labelled on every page"


@pytest.mark.parametrize("name", VIEWS)
def test_view_explains_an_unreachable_backend(open_view, name):
    app = open_view(name, f"http://127.0.0.1:{free_port()}")
    assert not app.exception
    shown = " ".join(e.value for e in [*app.error, *app.warning])
    assert "not reachable" in shown or name == "live_monitoring.py"


def test_incident_shows_all_required_fields(open_view, backend):
    alert = ApiClient(backend).alerts(limit=1).items[0]
    page = everything(open_view("incidents.py", backend, alert=alert.alert_id))
    for expected in (alert.alert_id, alert.attack_family, "Model confidence", "Why it was flagged", "History"):
        assert expected in page


def test_unknown_incident_is_explained(open_view, backend):
    app = open_view("incidents.py", backend, alert="nope")
    assert not app.exception
    assert "This alert does not exist" in everything(app)


def test_operator_can_change_status_only_with_an_accepted_key(open_view, backend):
    client = ApiClient(backend)
    alert_id = client.alerts(status=("new",), limit=1).items[0].alert_id
    app = open_view("incidents.py", backend, alert=alert_id)
    assert not [b for b in app.button if b.label == "Resolve"]

    app.session_state["_operator_key"] = "wrong"
    app.run()
    next(b for b in app.button if b.label == "Resolve").click().run()
    assert "did not accept this operator key" in app.error[0].value
    assert "_operator_key" not in app.session_state
    assert client.alert(alert_id).status == "new"

    app.session_state["_operator_key"] = OPERATOR_KEY
    app.run()
    next(b for b in app.button if b.label == "Resolve").click().run()
    assert not app.exception
    assert client.alert(alert_id).status == "resolved"
