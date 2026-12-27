# Team Roles and Ownership

This document defines the five agreed team roles for the AI-Based IoT Intrusion Detection System (IoT AI IDS). Each subsystem has exactly one accountable owner. Collaborators may review and contribute suggestions, but ownership does not change without an explicit decision logged in `docs/project/decision-log.md`.

## Roles

### 1. Fateh — AI/ML Engineer & System Architect

**Accountable for:**
- ML research and experiment design
- Preprocessing strategy for the model
- Model training (binary and multiclass models)
- Model evaluation
- Explainability
- Model packaging
- Overall system architecture
- Interface design

### 2. MCYT (GitHub username: `mcy-e`) — Backend & Data Engineer

**Accountable for:**
- Ingestion infrastructure
- Data engineering implementation
- FastAPI backend
- PostgreSQL database
- Inference service integration
- Alerts persistence
- Docker backend

### 3. Lapirouz — IoT & Network Engineer

**Accountable for:**
- IoT topology design
- MQTT broker setup and operation
- Device simulation
- Packet capture
- Flow extraction
- Controlled network scenarios

> **Note:** Lapirouz's GitHub username is not yet available. Do not invite an assumed identity until a confirmed username is provided.

### 4. Okba (GitHub username: `dutch-van`) — Frontend & Dashboard Engineer

**Accountable for:**
- Streamlit/Plotly frontend
- SOC (Security Operations Center) pages
- Live monitoring views
- Alert visualization
- Charts
- API integration with backend

### 5. Akhina (GitHub username: `zakariadhouibet-tech`) — Project Manager & Academic Documentation Lead

**Accountable for:**
- Project organization
- Task tracking
- Literature and reference organization
- Meeting minutes
- Academic writing coordination and editing
- Slides and presentation preparation

> **Strictly non-technical.** Akhina does NOT perform coding, networking, data processing, ML, technical testing, or implementation work. Akhina's scope is limited to project management and academic documentation.

## Ownership Rules

1. **Exactly one accountable owner per subsystem.** Each subsystem listed above has a single named owner.
2. **Collaborators may review.** Any team member may review another's work, suggest changes, or provide feedback. Reviewing does not transfer ownership.
3. **Ownership changes require a decision log entry.** If ownership is reassigned, the change must be recorded in `docs/project/decision-log.md` with rationale.
4. **Escalation path.** If an owner is unavailable, the team lead (Fateh) may temporarily reassign responsibility via a logged decision.
