# IoT AI IDS

AI-driven network intrusion detection and monitoring platform for IoT environments — Advanced Networks semestral project.

## Overview

This project develops an intelligent intrusion detection system (IDS) specifically designed for IoT networks. The system combines machine learning with network monitoring to detect and alert on suspicious activities in IoT environments.

**Repository:** Private (academic semestral project)  
**Status:** In development  
**Tech Stack:** Proposed, pending validation

## Architecture

The system consists of several components:

- **IoT Layer:** Simulated IoT devices generating network traffic
- **Network Monitoring:** MQTT-based traffic collection and analysis
- **ML Pipeline:** Anomaly detection and intrusion classification
- **Backend API:** FastAPI-based service layer
- **SOC Dashboard:** Streamlit-based security monitoring interface

For detailed architecture documentation, see [docs/architecture/overview.md](docs/architecture/overview.md) and [docs/architecture/contracts.md](docs/architecture/contracts.md).

## Tech Stack (Proposed)

*Note: Technology selections are proposed pending validation through initial experiments and team review.*

- **Programming Language:** Python 3.x
- **ML Framework:** scikit-learn, XGBoost, PyTorch (pending validation)
- **Backend:** FastAPI (pending validation)
- **Database:** PostgreSQL (pending validation)
- **Dashboard:** Streamlit with Plotly (pending validation)
- **MQTT Broker:** Eclipse Mosquitto (pending validation)
- **Containerization:** Docker Compose (pending validation)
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

**Primary Dataset:** CICIoT2023 (pending schema audit)

- IoT-specific dataset with labeled attack traffic
- Covers multiple attack categories relevant to IoT environments
- **Caveat:** Feature schema must be audited before implementation. No assumed compatibility with CICFlowMeter output.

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
│   ├── project/
│   │   ├── README.md
│   │   ├── decision-log.md
│   │   └── work-packages.md
│   ├── research/
│   └── team/
│       └── roles-and-ownership.md
├── .env.example
├── .gitignore
├── CONTRIBUTING.md
└── README.md
```

## Getting Started

### Prerequisites

- Python 3.x
- Docker and Docker Compose
- Git

### Setup

1. Clone the repository:
   ```bash
   git clone https://github.com/zor4n6/iot-ai-ids.git
   cd iot-ai-ids
   ```

2. Create a virtual environment:
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. Install dependencies (pending implementation):
   ```bash
   pip install -r requirements.txt
   ```

4. Configure environment variables:
   ```bash
   cp .env.example .env
   # Edit .env with your configuration
   ```

5. Start services with Docker Compose (pending implementation):
   ```bash
   docker-compose up
   ```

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
- [API Contracts](docs/architecture/contracts.md)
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
