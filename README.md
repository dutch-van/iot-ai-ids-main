# IoT AI IDS

AI-driven network intrusion detection and monitoring platform for IoT environments — Advanced Networks semestral project.

## Overview

This project develops an intelligent intrusion detection system (IDS) specifically designed for IoT networks. The system combines machine learning with network monitoring to detect and alert on suspicious activities in IoT environments.

**Repository:** Private (academic semestral project)  
**Delivery status:** Validated replay-mode prototype for the tested backend, PostgreSQL persistence, alert, and dashboard workflows. Independent benchmark certification remains open; live-feature compatibility is not approved; live WebSocket delivery and TShark/Mosquitto testbed operation are not validated.

## Architecture

The system consists of several components:

- **IoT Layer:** Simulated IoT devices generating network traffic
- **Network Monitoring:** MQTT-based traffic collection and analysis
- **ML Pipeline:** Anomaly detection and intrusion classification
- **Backend API:** FastAPI-based service layer
- **SOC Dashboard:** Streamlit-based security monitoring interface

For detailed architecture documentation, see [docs/architecture/overview.md](docs/architecture/overview.md) and [docs/architecture/contracts.md](docs/architecture/contracts.md).

## Tech Stack

- **Programming Language:** Python 3.x
- **ML Framework:** scikit-learn 1.10.0 for the selected frozen bundles
- **Backend:** FastAPI; replay-mode API and persistence workflows validated
- **Database:** PostgreSQL 16.16 in the validated Compose deployment
- **Dashboard:** Streamlit with Plotly; replay-mode REST integration validated
- **MQTT Broker:** Eclipse Mosquitto testbed scaffold; operational validation pending
- **Containerization:** Docker Compose PostgreSQL/backend deployment validated; testbed services remain pending
- **Testing:** pytest

See [docs/project/decision-log.md](docs/project/decision-log.md) for detailed decision rationale and status.

## Team Roles

| Member | Role | Primary Responsibilities |
|--------|------|-------------------------|
| **Fateh** | ML & Architecture Lead | ML research, experiment design, system architecture, technical decisions |
| **MCYT** | Data Engineering & Backend | Dataset acquisition, API development, database design, backend infrastructure |
| **Lapirouz** | IoT & Network Engineer | IoT topology, MQTT testbed, network configuration, traffic generation |
| **Okba** | Dashboard & Frontend | SOC dashboard design, UI/UX, visualization, frontend implementation |
| **Akhina** | Project Coordination | Literature review, project tracking, documentation, presentation coordination (non-technical) |

**Akhina's Role:** Strictly non-technical - project coordination, literature/reference organization, meeting minutes, academic writing coordination/editing, slides/presentation.

## Dataset

**Primary Dataset:** CICIoT2023 CSV feature files. The audited snapshot contains 309 files with a consistent 39-feature schema; the local working copy has the dataset restored under `data/raw/`, while a clean checkout must obtain it separately. See [the dataset profile](docs/data/dataset_profile.md).

The offline pipeline derives labels from class-folder names, splits by source CSV, and trains on fixed-size packet-window features. These records are not automatically compatible with live flow features. The live extractor is a candidate only; see the [compatibility report](docs/data/live-feature-compatibility.md) before using its output.

## Model references

AdaBoost, Gradient Boosting, and MLP are included as candidate model families after reviewing [Intrusion Detection in CICIoT2023 Using ML and DL Approach](https://github.com/syedissambukhari/Intrusion-detection-in-CICIoT2023-Using-ML-and-DL-Approach). This project retrains its own estimators against the audited schema and leakage-aware splits. It does not use the upstream notebooks, serialized models, or reported metrics.

## Isolated testbed

An isolated Mosquitto testbed scaffold and bounded synthetic traffic scenarios are available under `deployment/testbed/`. Broker startup, real packet capture, and operational end-to-end validation remain pending. See the [testbed guide](deployment/testbed/README.md).

## Safe Authorized Lab-Only Use

⚠️ **IMPORTANT:** This project is for **educational and research purposes only**.

- All testing and development must occur in **authorized lab environments**
- Do not deploy on production networks without explicit authorization
- Do not use on networks you do not own or control
- All network traffic generation must be synthetic and controlled
- Comply with all applicable laws and institutional policies

## Project Structure

```
iot-ai-ids/
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   └── work_package.yml
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── architecture/
│   │   ├── overview.md
│   │   └── contracts.md
│   ├── data/
│   ├── ml/
│   ├── project/
│   │   ├── README.md
│   │   ├── decision-log.md
│   │   └── work-packages.md
│   ├── research/
│   └── team/
│       └── roles-and-ownership.md
├── scripts/
│   ├── audit_ciciot2023.py
│   ├── extract_live_features.py
│   ├── capture_testbed.sh
│   └── train_model.py
├── src/
│   ├── data_engineering/    # Dataset ingestion and candidate PCAP extraction
│   └── ml/                  # CICIoT2023 training, evaluation and export
├── deployment/
│   └── testbed/             # Isolated broker and synthetic traffic scaffold
├── models/
│   ├── README.md
│   └── baseline-manifest.json
├── tests/
│   ├── testbed/
│   └── ml/                  # ML pipeline tests
├── requirements-ml.txt
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

## Getting Started — Replay-mode prototype

### Prerequisites

- Docker Desktop with the Linux engine and Docker Compose
- Python 3.14 for the dashboard environment

### Setup

1. Extract the delivery package and enter its project directory.

2. Create a local environment file and replace the two credential placeholders:
   ```bash
   cp .env.example .env
   ```
   In PowerShell, use `Copy-Item .env.example .env`. Keep `DATA_SOURCE=replay`
   and `LIVE_FEATURE_COMPATIBILITY_APPROVED=false`. Never distribute or commit
   the resulting `.env`.

3. Start PostgreSQL and the backend:
   ```bash
   docker compose -f deployment/docker-compose.yml up -d --build
   ```
   Confirm `http://127.0.0.1:8000/health` reports `data_source: replay` and
   healthy database/model components.

4. In another terminal, install and start the dashboard:
   ```bash
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r src/frontend/requirements.txt
   .venv\Scripts\python.exe -m streamlit run src/frontend/app.py
   ```
   Open http://localhost:8501. The dashboard connects to the backend at
   `http://127.0.0.1:8000` by default; configure `IDS_API_URL` to change it.

5. Stop the backend when finished:
   ```bash
   docker compose -f deployment/docker-compose.yml down
   ```

The package does not include the 8.9 GB raw dataset. Provide a locally obtained,
valid 39-feature replay record to exercise `/predict`; do not interpret replay
inputs as live traffic. See the [replay-mode delivery guide](docs/project/replay-mode-prototype-delivery.md)
for the package contents, validation evidence, and limitations.

## Development Workflow

1. **Branch Strategy:** 
   - `main` - production-ready code
   - `develop` - integration branch for features
   - Feature branches for individual work packages

2. **Issue Tracking:** Use GitHub Issues with work package templates

3. **Code Review:** All changes require pull request review

4. **Testing:** Unit tests and integration tests required for all features

## Documentation

- [Architecture Overview](docs/architecture/overview.md)
- [CICIoT2023 Dataset Profile](docs/data/dataset_profile.md)
- [ML Training Guide](docs/ml/training-guide.md)
- [Model Artifact Notes](models/README.md)
- [Evaluation Plan](docs/research/evaluation-plan.md)
- [Live Feature Compatibility](docs/data/live-feature-compatibility.md)
- [Isolated Testbed Guide](deployment/testbed/README.md)
- [WP2/WP4 Implementation Notes](docs/project/wp2-wp4-implementation-notes.md)
- [API Contracts](docs/architecture/contracts.md)
- [PostgreSQL Deployment and Validation](docs/backend/postgresql-deployment.md)
- [Decision Log](docs/project/decision-log.md)
- [Work Packages](docs/project/work-packages.md)
- [Team Roles](docs/team/roles-and-ownership.md)

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines.

## License

Academic project - All rights reserved

## Contact

For questions about this project, contact the repository owner.

---

**Note:** This is an academic semestral project. Technology selections and implementations are subject to change based on research findings and validation results.
