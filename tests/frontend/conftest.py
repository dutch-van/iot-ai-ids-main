"""Shared fixtures. Integration tests talk to the mock API over real HTTP and WebSocket connections."""

from __future__ import annotations

import socket
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
import uvicorn

FRONTEND = Path(__file__).resolve().parents[2] / "src" / "frontend"
sys.path.insert(0, str(FRONTEND))

OPERATOR_KEY = "test-operator"


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@contextmanager
def serve(port: int):
    from mock_api.server import create_app

    config = uvicorn.Config(create_app(operator_token=OPERATOR_KEY), port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    wait_until(lambda: server.started)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        server.force_exit = True
        thread.join(timeout=5)


def wait_until(condition, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError("condition not met in time")
        time.sleep(0.02)


@pytest.fixture(scope="session")
def backend():
    with serve(free_port()) as url:
        yield url
