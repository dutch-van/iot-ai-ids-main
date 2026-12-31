from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from deployment.testbed.scenarios import LOOPBACK_PROBE_PORTS, run_loopback_recon_probe  # noqa: E402


def test_recon_probe_refuses_non_loopback_targets() -> None:
    with pytest.raises(ValueError, match="loopback"):
        run_loopback_recon_probe("192.0.2.10")


def test_recon_probe_refuses_ports_outside_the_allowlist() -> None:
    with pytest.raises(ValueError, match="allowlist"):
        run_loopback_recon_probe(ports=(22,))


def test_recon_probe_is_bounded_to_the_fixed_local_port_set(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[str, int]] = []

    class FakeConnection:
        def __enter__(self) -> "FakeConnection":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def fake_connect(address: tuple[str, int], timeout: float) -> FakeConnection:
        calls.append(address)
        assert timeout <= 2
        return FakeConnection()

    monkeypatch.setattr("deployment.testbed.scenarios.socket.create_connection", fake_connect)
    results = run_loopback_recon_probe()

    assert [port for _, port in calls] == list(LOOPBACK_PROBE_PORTS)
    assert all(address == "127.0.0.1" for address, _ in calls)
    assert len(results) == len(LOOPBACK_PROBE_PORTS)
    assert {item["result"] for item in results} == {"open"}
