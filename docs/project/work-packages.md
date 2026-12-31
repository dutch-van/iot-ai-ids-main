# Work Packages

This document defines the work packages (WP) for the IoT AI IDS project, their dependencies, gates, and ownership.

## Work Package Overview

| WP | Name | Owner | Dependencies | Current status | Acceptance gate |
|----|------|-------|--------------|----------------|-----------------|
| WP1 | Foundation & Design | Fateh | None | Docs and contracts present; team approval and Git baseline not verified | Architecture approved |
| WP2 | Dataset & Feature Compatibility | Fateh (lead), MCYT, Lapirouz | WP1 | Offline schema audited; one mirrored reference pair reproduced; live candidate has known semantic differences and is not approved | Compatibility demonstrated or limitations formally accepted |
| WP3 | ML Research & Experiments | Fateh | WP2 | Frozen bundles load and predict in the validated Python 3.14.7 compatibility environment; original SciPy/joblib versions remain undocumented; 8-class macro-F1 is below target | Model meets targets or limitation formally accepted |
| WP4 | IoT Testbed & Topology | Lapirouz | WP1 | Isolated scaffold and unit tests present; Docker engine, Mosquitto, and TShark operational validation pending | Testbed capture and extraction validated |
| WP5 | Backend Skeleton & API | MCYT | WP1 | SQLite and PostgreSQL 18.1 integration pass; Compose Linux backend with PostgreSQL 16.16 passes migration, health, real-model API, app/database restart persistence, concurrent grouping, and failure-path checks; live gate remains enforced | Passed for backend/database deployment; broader WP7 testbed integration remains pending |
| WP6 | SOC Dashboard | Okba | WP5 | All nine views render against the PostgreSQL 16 Compose backend in replay mode; a real DDoS prediction and alert were displayed; frontend suite 65 passed. Live WebSocket event delivery and testbed data remain unverified; see [dashboard integration validation](../frontend/backend-integration-validation.md) | Replay-mode REST prediction/alert workflow verified; real-time and testbed integration remain open |
| WP7 | Integration | Fateh, MCYT, Okba | WP3, WP4, WP5, WP6 | Pending | End-to-end flow works |
| WP8 | Evaluation | Fateh | WP7 | Pending operational evaluation | Benchmark and live evaluation complete |
| WP9 | Final Report & Demo | Akhina (docs), Fateh (technical) | WP8 | Pending | Report submitted, demo ready |

## WP1 — Foundation & Design

**Owner:** Fateh  
**Dependencies:** None  
**Gate:** Architecture document approved by team.

### Deliverables
- System architecture overview (`docs/architecture/overview.md`)
- Architecture contracts (`docs/architecture/contracts.md`)
- Team roles and ownership (`docs/team/roles-and-ownership.md`)
- Technology decision log (`docs/project/decision-log.md`)
- Repository structure and initial documentation

### Acceptance Criteria
- All team members have reviewed and approved the architecture.
- Technology selections are documented with rationale.
- Repository is set up with contributing guidelines.

## WP2 — Dataset & Feature Compatibility

**Owner:** Fateh (accountable), with MCYT and Lapirouz as collaborators  
**Dependencies:** WP1  
**Gate:** Offline schema and live feature semantics verified, or incompatibility is explicitly accepted with live inference disabled.

### Deliverables
- CICIoT2023 dataset audit report (available)
- Reference and candidate feature-extraction compatibility report (available; provenance and live parity gates remain open)
- Schema mapping/transformation layer (if needed)
- Updated schema contract in `docs/architecture/contracts.md`

### Acceptance Criteria
- Offline dataset schema documented (39 columns).
- Candidate output shape documented, with semantic mismatches identified.
- Official supplementary-source provenance or an authoritative sample still required.
- No live input is sent to the frozen model before the compatibility gate passes.

### Collaborators
- **MCYT:** Backend data engineering perspective, PostgreSQL schema design.
- **Lapirouz:** Flow extraction tool expertise, testbed capture validation.

## WP3 — ML Research & Experiments

**Owner:** Fateh  
**Dependencies:** WP2  
**Gate:** Model achieves target metrics on benchmark.

### Deliverables
- Preprocessing pipeline
- Trained models (binary, 8-class, optional 34-class)
- Evaluation report with metrics
- Model artifacts with metadata
- Explainability analysis

### Acceptance Criteria
- Binary model: Recall ≥ 0.95, FPR ≤ 0.05.
- 8-class model: Macro-F1 ≥ 0.80.
- All evaluation metrics reported per `docs/research/evaluation-plan.md`.
- No data leakage (grouped split, preprocessing fit on training only).

## WP4 — IoT Testbed & Topology

**Owner:** Lapirouz  
**Dependencies:** WP1  
**Gate:** Testbed generates representative traffic captures.

### Deliverables
- IoT topology design document
- MQTT broker setup (Mosquitto)
- Device simulation scripts
- Packet capture configuration
- Controlled network scenarios
- Flow extraction pipeline integration

### Acceptance Criteria
- Testbed generates repeatable benign traffic and any explicitly authorized, isolated scenarios.
- Packet capture produces usable PCAP files.
- Feature extraction produces vectors compatible with the model contract before inference is enabled.

## WP5 — Backend Skeleton & API

**Owner:** MCYT  
**Dependencies:** WP1  
**Gate:** API endpoints functional with mock data.

### Deliverables
- FastAPI application skeleton
- PostgreSQL schema and migrations
- Inference service integration point
- Alert persistence layer
- Docker Compose configuration
- API documentation (OpenAPI/Swagger)

### Acceptance Criteria
- API endpoints respond correctly to test requests.
- PostgreSQL stores and retrieves alerts.
- Docker Compose starts all services.
- API contracts match `docs/architecture/contracts.md`.
- Mock-based cascade tests pass; these do not count as evidence that the frozen classifiers load or infer correctly.
- Live prediction routes remain blocked until feature compatibility is explicitly approved.

## WP6 — SOC Dashboard

**Owner:** Okba  
**Dependencies:** WP5  
**Gate:** Dashboard displays mock alerts and live data.

### Deliverables
- Streamlit application skeleton
- SOC dashboard pages (overview, alerts, network status)
- Alert visualization components
- Live monitoring views
- API integration with backend

### Acceptance Criteria
- Dashboard loads and displays data from backend API.
- Alert visualization is functional.
- Live monitoring updates in real-time.

## WP7 — Integration

**Owner:** Fateh (accountable), with MCYT and Okba as collaborators  
**Dependencies:** WP3, WP4, WP5, WP6  
**Gate:** End-to-end flow from IoT device to dashboard works.

### Deliverables
- Integrated system deployment
- End-to-end test scenarios
- Performance baseline (latency, throughput)
- Integration test suite

### Acceptance Criteria
- Traffic from IoT testbed flows through detection pipeline to dashboard.
- Alerts appear on dashboard within acceptable latency.
- System runs stably for extended period.

### Collaborators
- **MCYT:** Backend integration, API stability.
- **Okba:** Frontend integration, data flow validation.

## WP8 — Evaluation

**Owner:** Fateh  
**Dependencies:** WP7  
**Gate:** Benchmark and live testbed evaluation complete.

### Deliverables
- Benchmark evaluation report
- Live testbed operational evaluation report
- Performance comparison (benchmark vs. live)
- Model drift analysis (if applicable)

### Acceptance Criteria
- All metrics from `docs/research/evaluation-plan.md` reported.
- Benchmark and live evaluations documented separately.
- Performance gaps identified and analyzed.

## WP9 — Final Report & Demo

**Owner:** Akhina (academic documentation), Fateh (technical content)  
**Dependencies:** WP8  
**Gate:** Report submitted, demo prepared.

### Deliverables
- Final academic report
- Presentation slides
- Demo script and rehearsal
- Repository documentation cleanup

### Acceptance Criteria
- Report meets academic requirements.
- Slides are clear and professional.
- Demo runs successfully.

### Collaborators
- **Fateh:** Technical review, model performance data.
- **All team members:** Content review, proofreading.

## Ownership Notes

- Each work package has **exactly one accountable owner**.
- Collaborators may review and contribute but do not change ownership.
- Ownership changes require a decision log entry in `docs/project/decision-log.md`.
- Akhina's role is **strictly non-technical** (project management, academic writing, slides).
