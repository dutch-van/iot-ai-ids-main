# ML Training Guide

This guide covers the offline CICIoT2023 benchmark pipeline in `src/ml/`.

## 1. Prepare the dataset

The audited CICIoT2023 **CSV feature files** are restored under `data/raw/` in this local working copy. A clean clone must obtain and extract them there, preserving the class folders. See `data/raw/README.md` and `docs/data/dataset_profile.md`. The audited input contains 309 CSV files and approximately 46.8 million rows; raw data remains excluded from Git.

Optionally refresh the audit before training:

```bash
python scripts/audit_ciciot2023.py --input-dir data/raw
```

## 2. Set up the environment

Python 3.10+ is required. From the repository root:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-ml.txt
```

On Linux/macOS, activate with `source .venv/bin/activate` instead.

## 3. Train models

The default task is the eight-class family classifier. The frozen family bundle is at `models/artifacts/`; the selected family-aware binary bundle is at `models/experiments/binary-rf-family-split/`. Both are local-only, verified against `models/baseline-manifest.json`, and must not be overwritten. Write new runs to fresh experiment directories:

```powershell
python scripts/train_model.py --task family --model random_forest --artifact-dir models/experiments/family-rf-new
```

Run a binary model or alternative candidate in a separate experiment directory:

```powershell
python scripts/train_model.py --task binary --model random_forest --artifact-dir models/experiments/binary-rf
python scripts/train_model.py --task family --model extra_trees --artifact-dir models/experiments/family-extra-trees
python scripts/train_model.py --task family --model logistic_regression --artifact-dir models/experiments/family-logreg
python scripts/train_model.py --task family --model adaboost --artifact-dir models/experiments/family-adaboost
python scripts/train_model.py --task family --model gradient_boosting --artifact-dir models/experiments/family-gradient-boosting
python scripts/train_model.py --task family --model mlp --artifact-dir models/experiments/family-mlp
```

For the optional fine-grained task:

```powershell
python scripts/train_model.py --task fine --model random_forest --artifact-dir models/experiments/fine-rf
```

Supported estimators: `dummy`, `decision_tree`, `random_forest`, `extra_trees`, `logistic_regression`, `adaboost`, `gradient_boosting`, and `mlp`. The last three are additional candidates based on the model families explored in the [CICIoT2023 ML/DL reference repository](https://github.com/syedissambukhari/Intrusion-detection-in-CICIoT2023-Using-ML-and-DL-Approach). They are retrained here using this project's audited 39-feature schema, source-file-grouped splits, and training-only preprocessing; the upstream notebooks and serialized model files are not used.

The `mlp` option is scikit-learn's `MLPClassifier`, not the upstream repository's saved model. Candidate configurations are defined in `src/ml/training.py`. Results must be generated with the same split and sampling settings before comparing candidates; no performance results from the reference repository are attributed to this project.

Useful options:

- `--max-rows-per-class`: reservoir sample limit for each class in each split; default `25000`.
- `--chunk-size`: rows read per CSV chunk; default `50000`.
- `--seed`: reproducibility seed; default `42`.
- `--data-dir`: dataset root; default `data/raw`.
- `--artifact-dir`: output path; default `models/artifacts`.

## 4. Inspect the result

Each output directory contains:

- the six files required by the FastAPI backend;
- `evaluation.json`, with the train/validation/test sampling summary, class support, confusion matrix and metrics.

Use the **validation** metrics to compare candidate models. Keep the held-out **test** split for final reporting. Inspect `class_coverage`, `single_file_classes_are_train_only`, `single_file_families_are_train_only`, and the family-level split/sample counts before interpreting scores. In the current dataset layout, Brute Force has only one source CSV and therefore has no independent validation/test capture. Fine-grained categories with one source file have the same limitation.

The pipeline groups by source CSV rather than randomly splitting rows, fits `StandardScaler` on training rows only, and uses bounded deterministic sampling. For binary classification, source files are first split within their original attack family (and benign class), then attack-family labels are collapsed to `Attack`. This prevents the binary split from accidentally omitting entire families from validation or test simply because all attacks share one binary target. A family represented by one source file (currently Brute Force in the audited layout) remains training-only and cannot receive an independent held-out score.

The `evaluation.json` report records the seed, sample cap, source-file counts by family, raw/valid/invalid row counts by family, and the actual family composition of the sampled rows in every partition. Inspect these fields before interpreting binary metrics. Scores describe the sampled CICIoT2023 benchmark, not live network performance.

## 5. Load the selected model in the backend

The pipeline exports a backend-compatible bundle. After reviewing a candidate's validation and held-out test report, configure `MODEL_PATH` in `.env` to point to that candidate directory (for example, `models/experiments/family-rf`). Frozen-bundle metadata records Python 3.14.7, NumPy 2.6.0, pandas 3.1.2, and scikit-learn 1.10.0. Both selected bundles pass local replay API/persistence integration with SQLite, direct PostgreSQL 18.1, and the Compose PostgreSQL 16.16/Linux backend deployment. The original SciPy/joblib versions are not recorded. Runtime pins are in [`requirements-model-runtime.txt`](../../requirements-model-runtime.txt), and the validation limits are in [`model-runtime-validation.md`](model-runtime-validation.md). This does not approve the live-feature extractor or establish full benchmark behavior. Verify:

```bash
curl http://127.0.0.1:8000/health
curl http://127.0.0.1:8000/model/info
```

`/health` should report the model component as ready. `/model/info` should publish the benchmark metrics consumed by the Streamlit dashboard.

## 6. Live-testbed warning

These artifacts are trained on CICIoT2023's fixed-size packet-window CSV representation. They must not be used for arbitrary live bidirectional-flow vectors until Fateh, MCYT and Lapirouz confirm feature-by-feature semantic compatibility. If the representations differ, train a separate live-testbed model using labelled captures produced by the actual extractor.
