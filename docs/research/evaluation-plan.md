# Evaluation Plan

This document defines the evaluation strategy for the AI-Based IoT Intrusion Detection System models and the live testbed.

## Classification Tasks

### 1. Binary Classification (Primary)

- **Objective:** Distinguish benign traffic from malicious traffic.
- **Labels:** `Benign` vs `Attack`.
- **Priority:** This is the minimum viable detection capability. All other tasks build on this.

### 2. 8-Class Classification

- **Objective:** Identify the category of attack.
- **Classes:** `Benign`, `DDoS`, `DoS`, `Recon`, `Web-based`, `Brute Force`, `Spoofing`, and `Mirai`.
- **Priority:** Secondary task, deployed after binary model meets performance targets.

### 3. 34-Class Classification (Optional)

- **Objective:** Fine-grained attack identification.
- **Classes:** The 34 observed dataset folder labels, with `Benign_Final` normalized to `Benign`.
- **Priority:** Optional stretch goal. Only pursued if 8-class results justify the complexity.

## Dataset and Split Strategy

### Leakage Controls

To prevent data leakage between training, validation, and test sets:

1. The implemented pipeline assigns whole source CSV files to train, validation, or test; rows from a file never cross partitions. This is a practical grouping unit and does not prove distinct files are independent captures.
2. Do not use random row-level splitting. A single-file class is train-only; a two-file class has no validation file. Report the resulting class coverage and support.
3. Repeated feature rows are retained by default. The available audit counts duplicates within chunks only, so it does not establish cross-file duplication. Any deduplication should be a separately justified experiment.
4. For binary classification, split files within their original attack family before collapsing attack labels to `Attack`, to retain family coverage where source files permit.

### Preprocessing

- **Fit on training data only:** All preprocessing parameters (scalers, encoders, imputers) must be fitted exclusively on the training set.
- **Apply to validation/test:** Transform validation and test sets using the fitted training parameters.
- The implemented pipeline drops rows with non-numeric, missing, or infinite feature values and fits `StandardScaler` on training rows only.
- The current implementation does not use SMOTE or cross-validation. Any later oversampling or cross-validation must be introduced as a separate experiment and applied only within training partitions.

### Sampling

The dataset contains approximately 46.8 million rows. The pipeline reads CSV files in chunks and uses deterministic reservoir sampling, capped by default at 25,000 rows per class per split. Record the seed and cap with every run; unless explicitly run on all rows, results describe the sampled benchmark.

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
| **Balanced accuracy / class coverage** | Show class-balanced performance and which configured classes have held-out examples. |

### Metric Reporting Requirements

- Report metrics with the split, sample cap, seed, class support and coverage.
- Include confusion matrix for each model.
- Report class-wise metrics for multiclass tasks.
- Compare against baseline (random, majority class) where relevant.

### Frozen Baseline Disposition and Certification

- Treat the selected bundles' saved evaluation reports as historical benchmark evidence. A later replay using regenerated file splits is diagnostic only unless its test files are proven disjoint from the model's training files.
- The restored CICIoT2023 CSV files match the local dataset manifest (309/309 hashes), but neither the frozen reports nor the manifest records the original per-file split assignments. The frozen-model benchmark is therefore not independently certified.
- Do not present a newly generated split of the same files as the original split or as an independent holdout for a model whose training-file assignments are unknown.
- For future certification, version the evaluation protocol and dataset snapshot. Record each source file's relative path, label, size, and SHA-256; record its train/validation/test assignment and the split implementation/version; bind the model and preprocessor hashes to that run; and preserve the full metrics, supports, coverage, confusion matrices, runtime, and sampling configuration.
- To evaluate the existing frozen models independently, use source captures that can be shown to be absent from their training data. If that separation cannot be established, train a new candidate in a separate versioned experiment with the file-level split fixed before training. Never overwrite the frozen baseline.

### Candidate models and provenance

The pipeline supports a dummy baseline, Decision Tree, Random Forest, Extra Trees, Logistic Regression, AdaBoost, Gradient Boosting, and scikit-learn MLP. AdaBoost, Gradient Boosting, and MLP were added after reviewing the [CICIoT2023 ML/DL reference repository](https://github.com/syedissambukhari/Intrusion-detection-in-CICIoT2023-Using-ML-and-DL-Approach). This is methodological inspiration only: this project uses its own feature schema, grouped splits, preprocessing, and fitted estimators. It does not use upstream notebooks or serialized models, and upstream metrics are not project results. Use validation metrics for candidate selection and reserve the held-out test split for final reporting.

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
