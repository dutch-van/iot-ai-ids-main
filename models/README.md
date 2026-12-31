# Model artifacts

The CICIoT2023 training pipeline and supported estimators are documented in the [ML training guide](../docs/ml/training-guide.md).

The selected frozen family and binary model bundles were restored into this local working copy from the adjacent advanced checkout and verified against [baseline-manifest.json](baseline-manifest.json). The manifest records the expected SHA-256 fingerprints and benchmark metadata. The raw CICIoT2023 dataset was also restored locally; both dataset files and model binaries remain excluded from version control, so a clean clone must obtain them separately.

The bundle at `models/artifacts/` is the eight-class family baseline; `models/experiments/binary-rf-family-split/` is the selected binary baseline. Do not overwrite either. New candidates belong in fresh directories under `models/experiments/`.

The classifiers fail to deserialize in the inherited Python 3.13.5/scikit-learn 1.8.0 environment. A dedicated CPython 3.14.7 environment with the recorded NumPy 2.6.0, pandas 3.1.2, and scikit-learn 1.10.0 versions now loads both bundles and runs representative offline predictions through the production loader. The training metadata omits SciPy and joblib versions; the verified compatibility environment uses SciPy 1.18.1 and joblib 1.6.0, not proven original serialization versions. See the [runtime validation report](../docs/ml/model-runtime-validation.md) and [pinned environment](../requirements-model-runtime.txt).

The saved bundle reports are historical benchmark evidence: binary test attack recall 0.98104 and FPR 0.00072, and family validation/test macro-F1 0.668296/0.551740. A later replay on the restored dataset is diagnostic only because its regenerated source-file split differs from the saved summaries. Per-file training/test assignments were not recorded, so neither the historical report nor the replay is certified as an independent holdout; the benchmark gate remains open. See the [benchmark validation report](../docs/ml/benchmark-validation.md). Brute Force has no independent test support. None of these offline metrics validate live-testbed performance.

An exported bundle contains the classifier, fitted preprocessor, label mapping, feature schema, threshold configuration, and model metadata expected by the backend, plus an evaluation report.
