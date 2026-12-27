from __future__ import annotations

from datetime import UTC, datetime

import pytest

from components import charts, flow_tape, severity, text
from services.live_client import LivePrediction
from services.schemas import Contribution, Prediction

NOW = datetime(2026, 12, 27, 10, tzinfo=UTC)
HOSTILE = '<img src=x onerror="alert(1)">'


def flows(*classes: str, source: str = "iot-01") -> list[LivePrediction]:
    return [
        LivePrediction(
            NOW, Prediction(flow_id=f"f{i}", predicted_class=c, is_attack=c != "Benign", source_device=source)
        )
        for i, c in enumerate(classes)
    ]


def test_tape_escapes_untrusted_names():
    markup = flow_tape.markup(flows(*[HOSTILE] * 6, source=HOSTILE))
    assert "<img" not in markup
    assert "&lt;img" in markup


def test_tape_names_a_burst_once_even_with_benign_flows_between():
    markup = flow_tape.markup(flows("Benign", *["DDoS", "Benign", "Benign"] * 6))
    assert markup.count("DDoS</b>") == 1
    assert "6 flagged as attacks" in markup


def test_tape_separates_distant_bursts_and_skips_single_attacks():
    quiet = ["Benign"] * (flow_tape.BURST_GAP + 1)
    markup = flow_tape.markup(flows(*["DDoS"] * 6, *quiet, *["DDoS"] * 6, *quiet, "Mirai"))
    assert markup.count("DDoS</b>") == 2
    assert "Mirai</b>" not in markup


def test_tape_keeps_every_burst_name_apart():
    crowded = flow_tape.markup(flows(*["Reconnaissance"] * 6, *["Mirai"] * 6, *["Benign"] * 40))
    assert "Reconnaissance</b>" in crowded and "Mirai</b>" in crowded
    assert crowded.count("margin-left") == 1, "a gap opens before the second burst"
    roomy = flow_tape.markup(flows(*["DDoS"] * 6, *["Benign"] * 40, *["Mirai"] * 20))
    assert "margin-left" not in roomy
    at_edge = flow_tape.markup(flows(*["Benign"] * 40, *["Reconnaissance"] * 6))
    assert '<b class="end">Reconnaissance</b>' in at_edge


@pytest.mark.parametrize(("level", "lit"), [("low", 1), ("medium", 2), ("high", 3), ("critical", 4), ("odd", 0)])
def test_severity_is_readable_without_color(level, lit):
    assert severity.glyph(level).count('class="on"') == lit
    assert level.capitalize() in severity.badge(level)


def test_escaping_for_each_output():
    assert text.html(HOSTILE) == "&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"
    assert text.plot("<b>x</b>") == "&lt;b&gt;x&lt;/b&gt;"
    assert text.markdown("[a](http://b) :red[x]") == r"\[a\]\(http\://b\) \:red\[x\]"
    assert len(text.html("x" * 5000)) == text.MAX_TEXT


@pytest.mark.parametrize(
    ("value", "expected"), [(0, "0"), (9999, "9,999"), (164_000, "164K"), (2_500_000, "2.5M"), (None, "Not reported")]
)
def test_numbers(value, expected):
    assert text.number(value) == expected


def test_contribution_colors_follow_the_sign():
    figure = charts.contributions(
        [Contribution(feature="Rate", shap_value=0.4), Contribution(feature="IAT", shap_value=-0.2)]
    )
    colors = dict(zip(figure.data[0].y, figure.data[0].marker.color, strict=True))
    assert colors["Rate"] != colors["IAT"]
    low, high = figure.layout.xaxis.range
    assert low < -0.2 and high > 0.4


def test_contributions_accept_a_single_feature():
    assert charts.contributions([Contribution(feature="Rate", shap_value=0.4)]).data
