# Dashboard

The IoT IDS security dashboard (WP6). Owner: Okba. Built with Streamlit and Plotly.

## Run it

From the repository root, on Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r src/frontend/requirements-dev.txt
.venv\Scripts\python src/frontend/run_dev.py
```

Then open http://localhost:8501. `run_dev.py` starts a mock API with sample data together with the dashboard. To try the incident actions, unlock them with the mock's sample key, `lab-operator`.

Switch between light and dark in the menu at the top right.

## Use the real backend

Set the address and start only the dashboard:

```powershell
$env:IDS_API_URL = "http://127.0.0.1:8000"
.venv\Scripts\python -m streamlit run src/frontend/app.py
```

| Variable | Default | Purpose |
| --- | --- | --- |
| `IDS_API_URL` | `http://127.0.0.1:8000` | Backend base URL, including any prefix such as `/api/v1` |
| `IDS_WS_URL` | derived from the URL above, plus `/ws/live` | Live feed address |
| `IDS_API_TOKEN` | none | Sent as a bearer token when reading data |
| `IDS_API_TIMEOUT` | `5` | Seconds to wait for an answer |

A local `.env` file works too. The dashboard listens on this computer only; change `server.address` in `.streamlit/config.toml` to share it on the lab network.

## Structure

```
src/frontend/
├── app.py            navigation and page shell
├── settings.py       configuration from the environment
├── run_dev.py        mock API and dashboard in one command
├── views/            one file per page
├── components/       theme, charts, flow tape, severity, layout, operator actions
├── services/         REST client, WebSocket client, typed responses, caching
├── assets/           stylesheet and logo
└── mock_api/         sample backend for development and tests
```

Views only arrange components and ask `services/data.py` for data. HTTP and WebSocket code stays in `services/`.

The textbook calls the page folder `pages/`. It is `views/` here because Streamlit runs a folder named `pages/` by itself, without `app.py`, when a page address is the first one opened.

## Tests

```powershell
.venv\Scripts\python -m pytest tests/frontend
```

The tests start the mock API themselves and cover the clients, escaping of untrusted text, outages, reconnection, operator actions and every page.
