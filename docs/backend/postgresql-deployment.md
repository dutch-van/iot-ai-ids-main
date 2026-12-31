# PostgreSQL Deployment and Validation

## Schema and startup

Alembic migrations are the schema source of truth. The initial revision,
`9c1d55ed0c8d`, creates the flow, model-version, prediction, alert, and alert-history
tables, their foreign keys, uniqueness constraints, and indexes.

Set `DATABASE_URL` to a SQLAlchemy PostgreSQL URL and apply migrations with:

```powershell
$env:DATABASE_URL = "postgresql+psycopg://<user>:<password>@<host>:5432/<database>"
.\.venv\Scripts\python.exe -m alembic upgrade head
.\.venv\Scripts\python.exe -m alembic check
```

The Compose backend waits for PostgreSQL health, runs `alembic upgrade head`, and only
then starts Uvicorn. Set `BACKEND_HOST_PORT` to choose the host-side API port when
the default `8000` is already occupied. PostgreSQL startup does not call `Base.metadata.create_all`;
SQLite retains that behavior for isolated local tests. A PostgreSQL deployment must
therefore apply its migration before the application registers model versions or
serves requests.

## PostgreSQL integration tests

The optional tests use the real selected model bundles and local attack CSV. Point
`POSTGRES_TEST_DATABASE_URL` at a **dedicated disposable database**; the tests apply
pending migrations and add uniquely identified flows, predictions, alerts, and
history records. They do not clear or drop existing data.

```powershell
$env:POSTGRES_TEST_DATABASE_URL = "postgresql+psycopg://<user>:<password>@<host>:5432/<test_database>"
.\.venv\Scripts\python.exe -m pytest -q tests/backend/test_real_model_api.py -k postgres
```

The tests cover API inference and persistence across an application restart,
concurrent same-source alert grouping, and transaction rollback after a simulated
alert-persistence failure. PostgreSQL alert grouping uses transaction-scoped advisory
locks so concurrent requests cannot lose occurrence-count updates.

## Validation evidence and limits

- An isolated local PostgreSQL **18.1** cluster applied the initial migration to a
  clean database. `alembic current` reported `9c1d55ed0c8d (head)`, and `alembic
  check` reported no pending schema operations.
- The PostgreSQL integration tests passed **3/3**. Eight concurrent same-source
  attack requests produced one alert with `occurrence_count = 8`; a forced
  persistence-stage failure returned HTTP 500 without leaving its flow or prediction.
- The Compose deployment built the Linux backend image with CPython 3.14.7 and the
  pinned runtime; `pip check` was clean. The `postgres:16-alpine` image reported
  PostgreSQL **16.16** on Linux. Startup applied revision `9c1d55ed0c8d` before
  Uvicorn, and the in-container `alembic check` found no pending operations.
- Both Compose services passed their health checks. A real DDoS sample returned the
  expected hierarchical prediction and alert; alert detail and model registration
  remained available after restarting both PostgreSQL and the backend.
- Eight concurrent same-source requests against Compose PostgreSQL 16.16 produced
  one alert with `occurrence_count = 8`. Duplicate flow submission returned `409`;
  a non-finite feature returned sanitized `422` and created no flow record.
- Live inference remains disabled until feature compatibility is approved. These
  database/API checks use replayed offline features and do not validate live capture,
  TShark, Mosquitto, or end-to-end testbed operation.
- The validated SciPy and joblib versions establish runtime compatibility only;
  their original training versions remain unknown.
