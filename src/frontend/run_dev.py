"""Start the mock API and the dashboard together:  python src/frontend/run_dev.py"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
API_PORT, UI_PORT = os.getenv("MOCK_API_PORT", "8000"), os.getenv("DASHBOARD_PORT", "8501")


def main() -> int:
    env = os.environ | {"IDS_API_URL": f"http://127.0.0.1:{API_PORT}"}
    mock = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "mock_api.server:app", "--port", API_PORT, "--log-level", "warning"], cwd=HERE
    )
    try:
        return subprocess.call(
            [sys.executable, "-m", "streamlit", "run", "app.py", "--server.port", UI_PORT], cwd=HERE, env=env
        )
    except KeyboardInterrupt:
        return 0
    finally:
        mock.terminate()


if __name__ == "__main__":
    sys.exit(main())
