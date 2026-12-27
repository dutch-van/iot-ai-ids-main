# Evaluation Plan

This document defines the evaluation strategy for the AI-Based IoT Intrusion Detection System models and the live testbed.

## Classification Tasks

### 1. Binary Classification (Primary)

- **Objective:** Distinguish benign traffic from malicious traffic.
- **Labels:** `benign` (0) vs `malicious` (1).
- **Priority:** This is the minimum viable detection capability. All other tasks build on this.

### 2. 8-Class Classification

- **Objective:** Identify the category of attack.
- **Classes:** The 8 primary attack categories present in the CICIoT2023 dataset (e.g., DDoS, DoS, Reconnaissance, Brute Force, Mirai, Botnet, Web Attack, Spoofing — exact classes to be confirmed after dataset audit).
- **Priority:** Secondary task, deployed after binary model meets performance targets.

### 3. 34-Class Classification (Optional)

- **Objective:** Fine-grained attack identification.
- **Classes:** All 34 attack subtypes in the CICIoT2023 dataset.
- **Priority:** Optional stretch goal. Only pursued if 8-class results justify the complexity.

## Dataset and Split Strategy

### Leakage Controls

To prevent data leakage between training, validation, and test sets:

1. **Grouped split by capture/session:** Prefer splitting by capture session or time window rather than random row-level splitting. Flows from the same session or capture period must not appear in both training and test sets.
2. **No random row-level split:** Random splitting risks near-duplicate flows across splits, inflating metrics.
3. **Deduplication:** Remove exact or near-duplicate rows before splitting.
4. **Temporal ordering (if applicable):** If the dataset has timestamps, consider time-based splits to simulate real deployment.

### Preprocessing

- **Fit on training data only:** All preprocessing parameters (scalers, encoders, imputers) must be fitted exclusively on the training set.
- **Apply to validation/test:** Transform validation and test sets using the fitted training parameters.
- **SMOTE only inside training:** Synthetic oversampling (SMOTE or similar) must be applied only to the training folds, never to validation or test data.
- **SMOTE inside CV:** When using cross-validation, apply SMOTE within each training fold only.

### Cross-Validation

- Use stratified k-fold cross-validation on the training set for hyperparameter tuning.
- Report mean and standard deviation of metrics across folds.
- Final evaluation is always on the held-out test set.

## Evaluation Metrics

| Metric | Purpose |
|--------|---------|
| **Accuracy** | Overall correctness (may be misleading with class imbalance). |
| **Precision** | Proportion of true positives among predicted positives. |
| **Recall** | Proportion of true positives correctly identified. |
| **Macro-F1** | Unweighted mean of per-class F1 scores. Robust to imbalance. |
| **FPR (False Positive Rate)** | Proportion of benign traffic incorrectly flagged. Critical for operational usability. |
| **PR-AUC** | Area under the Precision-Recall curve. Preferred over ROC-AUC for imbalanced data. |
| **Confusion Matrix** | Visual breakdown of true/false positives and negatives per class. |

### Metric Reporting Requirements

- Report all metrics for binary and multiclass tasks.
- Include confusion matrix for each model.
- Report class-wise metrics for multiclass tasks.
- Compare against baseline (random, majority class) where relevant.

## Benchmark vs. Live Testbed Evaluation

### Benchmark Evaluation (Offline)

- **Data:** CICIoT2023 dataset (or equivalent).
- **Purpose:** Measure model performance under controlled conditions.
- **Metrics:** As defined above.
- **Owner:** Fateh (ML research).

### Live Testbed Operational Evaluation

- **Data:** Real traffic captured from the IoT testbed (Lapirouz's topology).
- **Purpose:** Assess model behavior in realistic, dynamic network conditions.
- **Additional metrics:**
  - Inference latency (per flow).
  - Throughput (flows/second).
  - Alert rate (alerts/hour) and false alarm rate in live conditions.
  - Model drift detection (if feature distributions shift).
- **Owner:** Fateh (ML), with Lapirouz (testbed) and MCYT (backend integration).

### Separation Principle

Benchmark evaluation and live testbed evaluation are **separate exercises**. Results from one do not substitute for the other. A model that performs well on the benchmark must still be validated on the live testbed before deployment.

## Success Criteria (Tentative)

| Task | Target Metric | Threshold |
|------|--------------|-----------|
| Binary | Recall | ≥ 0.95 |
| Binary | FPR | ≤ 0.05 |
| 8-Class | Macro-F1 | ≥ 0.80 |
| 34-Class | Macro-F1 | ≥ 0.60 (stretch) |

> **Note:** These thresholds are preliminary and will be revised after initial experiments and dataset audit.
