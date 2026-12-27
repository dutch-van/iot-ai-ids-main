# Architecture Contracts

This document defines the key contracts (interfaces) that components in the IoT AI IDS system must adhere to. These contracts ensure that independently developed components can integrate correctly.

> **Important:** The exact dataset feature schema must be verified before implementation begins. All contracts below are preliminary and subject to validation against the actual CICIoT2023 dataset schema and live flow extraction output.

## 1. Schema Contract

### Purpose
Defines the expected feature schema for model input.

### Requirements
* The schema contract specifies the exact list of feature names, their data types, units, and acceptable value ranges.
* Both the training pipeline (CICIoT2023 CSV) and the live inference pipeline (flow extraction output) must produce feature vectors conforming to this schema.
* Feature ordering must be deterministic and consistent.
* Missing features must be handled by an explicit imputation strategy defined in the contract.
* Extra features not in the schema must be rejected or logged.

### Status
DRAFT — Pending dataset schema audit. The CICIoT2023 dataset column names, types, and semantics must be documented before this contract can be finalized.

### Verification Steps
1. Obtain the CICIoT2023 dataset and inspect its CSV header and data types.
2. Run the flow extraction tool (e.g., CICFlowMeter) on sample captures from the IoT testbed.
3. Compare the output columns against the dataset schema.
4. Document any mismatches, naming differences, or semantic incompatibilities.
5. Define a mapping or transformation layer if needed.
6. Update this contract with the verified schema.

## 2. Model Artifact Contract

### Purpose
Defines the format and metadata for trained model artifacts.

### Requirements
* Each model artifact must include:
  + Model file (format TBD: .pkl, .joblib, .h5, or ONNX)
  + Metadata file (JSON) containing:
    - Model type (binary, 8-class, 34-class)
    - Training date and dataset version
    - Feature schema version
    - Preprocessing pipeline parameters (scaler, encoder)
    - Evaluation metrics (accuracy, precision, recall, F1)
    - Model author
* Model artifacts must NOT be stored in Git. They are stored in a designated artifact store or shared drive.
* The inference service must validate the artifact metadata before loading.

### Status
Proposed. Final format to be decided after ML research phase.

## 3. Prediction API Contract

### Purpose
Defines the REST API interface between the flow extraction pipeline and the inference service.

### Endpoint
POST /api/v1/predict

### Request Body
flow_id, timestamp (ISO 8601), source_ip, dest_ip, features (key-value pairs of feature names and float values)

### Response Body
flow_id, prediction (benign/malicious), class (DDoS/PortScan/BruteForce/...), confidence (float), model_version, timestamp

### Status
Proposed. Exact field names and types depend on the schema contract verification.

## 4. Alert Event Contract

### Purpose
Defines the structure of alert events stored in PostgreSQL and displayed on the dashboard.

### Alert Event Schema
| Field | Type | Description |
| --- | --- | --- |
| alert_id | UUID | Unique identifier |
| flow_id | string | Reference to the flow that triggered the alert |
| timestamp | datetime | When the alert was generated |
| source_ip | string | Source of the traffic |
| dest_ip | string | Destination of the traffic |
| attack_class | string | Predicted attack category |
| confidence | float | Model confidence score |
| severity | string | low / medium / high / critical |
| status | string | new / acknowledged / resolved / false_positive |
| model_version | string | Which model produced this prediction |

### Status
Proposed. Subject to review by backend and frontend owners.

## Cross-Contract Dependencies
* The Schema Contract is the foundation. It must be verified first.
* The Model Artifact Contract depends on the Schema Contract (feature list).
* The Prediction API Contract depends on both the Schema Contract and Model Artifact Contract.
* The Alert Event Contract depends on the Prediction API Contract.

## Action Items
1. Audit CICIoT2023 dataset schema (Owner: MCYT)
2. Run flow extraction on testbed captures (Owner: Lapirouz)
3. Compare schemas and document gaps (Owner: Fateh)
4. Finalize Schema Contract (Owner: Fateh, with MCYT and Lapirouz input)
5. Update all dependent contracts (All owners)
