# Decision Log

This document records significant technical and project decisions for the IoT AI IDS project. Each decision is logged with rationale, owner, and status.

> **Note:** Technology selections marked as "Proposed" are not yet validated. They will be confirmed or revised after initial experiments and team review.

## Decision Log

### DL-001: Repository Privacy

* **Date:** 2026-12-27
* **Decision:** Repository is **private**.
* **Rationale:** The project is an academic semestral project with unpublished research. Private access prevents premature public exposure and allows controlled collaboration.
* **Owner:** Fateh
* **Status:** Confirmed

### DL-002: Primary Programming Language

* **Date:** 2026-12-27
* **Decision:** Python is the primary language for all components (ML, backend, data processing, dashboard).
* **Rationale:** Python has the richest ecosystem for ML (scikit-learn, XGBoost, PyTorch), web APIs (FastAPI), and dashboards (Streamlit). Team familiarity is high.
* **Owner:** Fateh
* **Status:** Confirmed

### DL-003: Primary Dataset

* **Date:** 2026-12-27
* **Decision:** CICIoT2023 is the primary dataset for model training and benchmark evaluation, **subject to schema audit**.
* **Rationale:** CICIoT2023 is a recent, IoT-specific dataset with labeled attack traffic. It covers multiple attack categories relevant to IoT environments.
* **Caveat:** The exact feature schema (column names, types, units) must be audited before implementation. No assumed compatibility with CICFlowMeter output.
* **Owner:** Fateh (ML), MCYT (data engineering)
* **Status:** Proposed — pending schema audit

### DL-004: Backend Framework

* **Date:** 2026-12-27
* **Decision:** FastAPI is the backend framework.
* **Rationale:** FastAPI provides async support, automatic OpenAPI documentation, type validation, and high performance. It integrates well with PostgreSQL and ML inference pipelines.
* **Owner:** MCYT
* **Status:** Proposed — pending validation

### DL-005: Database

* **Date:** 2026-12-27
* **Decision:** PostgreSQL is the primary database for alerts and metadata persistence.
* **Rationale:** PostgreSQL provides ACID compliance, JSON support for flexible alert payloads, and robust scalability. It is well-supported by Docker and FastAPI.
* **Owner:** MCYT
* **Status:** Proposed — pending validation

### DL-006: Dashboard Framework

* **Date:** 2026-12-27
* **Decision:** Streamlit with Plotly for the SOC dashboard.
* **Rationale:** Streamlit enables rapid dashboard development in Python without requiring separate frontend expertise. Plotly provides interactive charts suitable for security monitoring.
* **Owner:** Okba
* **Status:** Proposed — pending validation

### DL-007: MQTT Broker

* **Date:** 2026-12-27
* **Decision:** Eclipse Mosquitto as the MQTT broker, with Paho-MQTT Python client for device simulation.
* **Rationale:** Mosquitto is lightweight, widely used, and well-documented. Paho-MQTT is the standard Python MQTT client library.
* **Owner:** Lapirouz
* **Status:** Proposed — pending validation

### DL-008: Containerization

* **Date:** 2026-12-27
* **Decision:** Docker Compose for multi-service orchestration (backend, database, MQTT broker, dashboard).
* **Rationale:** Docker Compose simplifies local development and deployment. It ensures reproducible environments across team members.
* **Owner:** MCYT
* **Status:** Proposed — pending validation

### DL-009: Testing Framework

* **Date:** 2026-12-27
* **Decision:** pytest as the testing framework.
* **Rationale:** pytest is the standard Python testing framework with rich plugin ecosystem, fixtures, and clear assertions.
* **Owner:** Fateh (ML tests), MCYT (backend tests)
* **Status:** Confirmed

### DL-010: Automated Blocking Policy

* **Date:** 2026-12-27
* **Decision:** No automated blocking in the initial scope. Alerts are informational only.
* **Rationale:** Automated blocking (e.g., firewall rule changes) introduces operational risk. In the initial phase, the system will only generate alerts for human review. Automated response may be considered in a future phase after evaluation.
* **Owner:** Fateh
* **Status:** Confirmed

## Decision Update Process

1. Any team member may propose a decision by creating a new entry or updating an existing one.
2. The accountable owner for the affected subsystem must review and approve.
3. Cross-cutting decisions require approval from all affected owners.
4. Status changes from "Proposed" to "Confirmed" require validation evidence (test results, benchmarks, team consensus).
5. All changes must be committed to this file with a clear commit message referencing the decision ID.

## Status Legend

| Status | Meaning |
| --- | --- |
| Confirmed | Decision is final and validated. |
| Proposed | Decision is tentative, pending validation. |
| Rejected | Decision was proposed but not adopted. |
| Revised | Decision was modified after initial proposal. |
