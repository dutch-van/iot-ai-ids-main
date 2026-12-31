"""Train, evaluate, and export backend-compatible CICIoT2023 model bundles."""

from __future__ import annotations

import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import (
    AdaBoostClassifier,
    ExtraTreesClassifier,
    GradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.neural_network import MLPClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

from .data import collect_sampled_splits, write_json
from .schema import (
    DATASET_VERSION,
    FAMILY_ORDER,
    FEATURES,
    FEATURE_SCHEMA_VERSION,
    FINE_LABELS,
    classification_type,
    ordered_classes,
)

MODEL_NAMES = (
    "dummy",
    "decision_tree",
    "random_forest",
    "extra_trees",
    "logistic_regression",
    "adaboost",
    "gradient_boosting",
    "mlp",
)


def build_classifier(name: str, seed: int) -> Any:
    """Construct a deterministic classifier candidate."""
    if name == "dummy":
        return DummyClassifier(strategy="prior")
    if name == "decision_tree":
        return DecisionTreeClassifier(
            random_state=seed,
            class_weight="balanced",
            min_samples_leaf=2,
        )
    if name == "random_forest":
        return RandomForestClassifier(
            n_estimators=250,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced_subsample",
            n_jobs=-1,
            random_state=seed,
        )
    if name == "extra_trees":
        return ExtraTreesClassifier(
            n_estimators=250,
            max_features="sqrt",
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
        )
    if name == "logistic_regression":
        return LogisticRegression(
            max_iter=400,
            class_weight="balanced",
            solver="lbfgs",
            random_state=seed,
        )
    if name == "adaboost":
        return AdaBoostClassifier(
            n_estimators=100,
            learning_rate=0.5,
            random_state=seed,
        )
    if name == "gradient_boosting":
        return GradientBoostingClassifier(
            n_estimators=100,
            learning_rate=0.1,
            max_depth=3,
            random_state=seed,
        )
    if name == "mlp":
        return MLPClassifier(
            hidden_layer_sizes=(64, 32),
            max_iter=200,
            early_stopping=True,
            n_iter_no_change=10,
            random_state=seed,
        )
    raise ValueError(f"Unknown model {name!r}; choose from {', '.join(MODEL_NAMES)}")


def _evaluate(
    classifier: Any,
    x: np.ndarray,
    y: np.ndarray,
    scaler: StandardScaler,
    class_names: list[str],
    class_to_index: dict[str, int],
    task: str,
) -> dict[str, Any]:
    if len(y) == 0:
        return {"available": False, "reason": "No rows were assigned to this split."}

    y_true = np.asarray([class_to_index[str(label)] for label in y], dtype=np.int64)
    transformed = scaler.transform(x)
    y_pred = classifier.predict(transformed).astype(np.int64)
    labels = list(range(len(class_names)))
    matrix = confusion_matrix(y_true, y_pred, labels=labels)

    result: dict[str, Any] = {
        "available": True,
        "rows": int(len(y_true)),
        "class_coverage": round(len(np.unique(y_true)) / max(1, len(class_names)), 6),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "balanced_accuracy": round(float(balanced_accuracy_score(y_true, y_pred)), 6),
        "precision_macro": round(float(precision_score(y_true, y_pred, average="macro", zero_division=0)), 6),
        "recall_macro": round(float(recall_score(y_true, y_pred, average="macro", zero_division=0)), 6),
        "f1_macro": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 6),
        "f1_weighted": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 6),
        "class_labels": class_names,
        "confusion_matrix": matrix.tolist(),
        "classification_report": classification_report(
            y_true,
            y_pred,
            labels=labels,
            target_names=class_names,
            output_dict=True,
            zero_division=0,
        ),
    }

    if hasattr(classifier, "predict_proba"):
        probabilities = classifier.predict_proba(transformed)
        if task == "binary" and "Attack" in class_to_index:
            positive_index = class_to_index["Attack"]
            result["pr_auc_attack"] = round(
                float(average_precision_score(y_true == positive_index, probabilities[:, positive_index])),
                6,
            )

    if task == "binary" and len(class_names) == 2 and class_names == ["Benign", "Attack"]:
        tn, fp, fn, tp = matrix.ravel()
        result["false_positive_rate"] = round(float(fp / (fp + tn)) if fp + tn else 0.0, 6)
        result["false_negative_rate"] = round(float(fn / (fn + tp)) if fn + tp else 0.0, 6)

    return result


def _frontend_benchmark(test_metrics: dict[str, Any], class_names: list[str]) -> dict[str, Any]:
    """Build the flat benchmark schema consumed by the Streamlit dashboard."""
    report = test_metrics.get("classification_report", {})
    per_class = []
    for class_name in class_names:
        class_metrics = report.get(class_name, {})
        per_class.append(
            {
                "class": class_name,
                "precision": float(class_metrics.get("precision", 0.0)),
                "recall": float(class_metrics.get("recall", 0.0)),
                "f1": float(class_metrics.get("f1-score", 0.0)),
                "support": int(class_metrics.get("support", 0)),
            }
        )

    matrix = test_metrics.get("confusion_matrix", [])
    attack_recall = None
    false_positive_rate = None
    false_negative_rate = None
    if matrix and "Benign" in class_names:
        benign_index = class_names.index("Benign")
        benign_total = int(sum(matrix[benign_index]))
        true_benign = int(matrix[benign_index][benign_index])
        false_positives = benign_total - true_benign
        attack_total = int(sum(sum(row) for row in matrix) - benign_total)
        false_negatives = int(
            sum(matrix[row_index][benign_index] for row_index in range(len(matrix)) if row_index != benign_index)
        )
        if benign_total:
            false_positive_rate = false_positives / benign_total
        if attack_total:
            attack_recall = (attack_total - false_negatives) / attack_total
            false_negative_rate = false_negatives / attack_total

    return {
        "dataset": "CICIoT2023",
        "split": "source-file-grouped held-out test split",
        "accuracy": test_metrics.get("accuracy"),
        "precision": test_metrics.get("precision_macro"),
        "recall": test_metrics.get("recall_macro"),
        "macro_f1": test_metrics.get("f1_macro"),
        "attack_recall": round(attack_recall, 6) if attack_recall is not None else None,
        "false_positive_rate": round(false_positive_rate, 6) if false_positive_rate is not None else None,
        "false_negative_rate": round(false_negative_rate, 6) if false_negative_rate is not None else None,
        "per_class": per_class,
        "confusion_matrix": {"labels": class_names, "matrix": matrix} if matrix else None,
    }


def train_and_export(
    data_dir: Path,
    artifact_dir: Path,
    task: str = "family",
    model_name: str = "random_forest",
    max_rows_per_class: int = 25_000,
    chunk_size: int = 50_000,
    seed: int = 42,
) -> dict[str, Any]:
    """Train on the training split, evaluate on val/test, and export six API artifacts."""
    if model_name not in MODEL_NAMES:
        raise ValueError(f"Unknown model {model_name!r}; choose from {', '.join(MODEL_NAMES)}")

    datasets, split_summary = collect_sampled_splits(
        data_dir=data_dir,
        task=task,
        max_rows_per_class=max_rows_per_class,
        chunk_size=chunk_size,
        seed=seed,
    )
    x_train, y_train = datasets["train"]
    x_val, y_val = datasets["val"]
    x_test, y_test = datasets["test"]
    if len(y_train) == 0:
        raise RuntimeError("Training split is empty; check the dataset layout and file labels.")
    if len(y_val) == 0:
        raise RuntimeError(
            "Validation split is empty. More independent source CSV files are required; "
            "do not fall back to random row splitting."
        )
    if len(y_test) == 0:
        raise RuntimeError(
            "Test split is empty. More independent source CSV files are required; "
            "do not fall back to random row splitting."
        )

    class_names = ordered_classes(task, set(str(label) for label in y_train))
    if task == "binary" and set(class_names) != {"Benign", "Attack"}:
        raise RuntimeError("Binary training requires both Benign and Attack rows in the training split.")
    if task == "family" and set(class_names) != set(FAMILY_ORDER):
        missing = sorted(set(FAMILY_ORDER).difference(class_names))
        raise RuntimeError(f"Family training is missing required classes: {missing}")
    if task == "fine" and len(class_names) != len(FINE_LABELS):
        raise RuntimeError(
            f"Fine-grained training requires all {len(FINE_LABELS)} audited classes; "
            f"found {len(class_names)}."
        )
    class_to_index = {label: index for index, label in enumerate(class_names)}
    y_train_encoded = np.asarray([class_to_index[str(label)] for label in y_train], dtype=np.int64)
    if set(str(label) for label in y_val).difference(class_to_index):
        raise RuntimeError("Validation split contains a target class absent from training.")
    if set(str(label) for label in y_test).difference(class_to_index):
        raise RuntimeError("Test split contains a target class absent from training.")

    # Fit all learned preprocessing on the training partition only.
    preprocessor = StandardScaler()
    x_train_scaled = preprocessor.fit_transform(x_train)
    classifier = build_classifier(model_name, seed)
    classifier.fit(x_train_scaled, y_train_encoded)

    validation_metrics = _evaluate(
        classifier, x_val, y_val, preprocessor, class_names, class_to_index, task
    )
    test_metrics = _evaluate(
        classifier, x_test, y_test, preprocessor, class_names, class_to_index, task
    )

    created_at = datetime.now(timezone.utc).isoformat()
    model_version = f"ciciot2023-{task}-{model_name}-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    artifact_dir.mkdir(parents=True, exist_ok=True)

    joblib.dump(classifier, artifact_dir / "classifier.joblib", compress=3)
    joblib.dump(preprocessor, artifact_dir / "preprocessor.joblib", compress=3)
    write_json(
        artifact_dir / "label_mapping.json",
        {str(index): label for index, label in enumerate(class_names)},
    )
    write_json(
        artifact_dir / "feature_schema.json",
        {
            "schema_version": FEATURE_SCHEMA_VERSION,
            "dataset_version": DATASET_VERSION,
            "representation": "CICIoT2023 fixed-size packet-window CSV features",
            "features": list(FEATURES),
        },
    )
    threshold_config = {"attack_threshold": 0.5} if task == "binary" else {}
    write_json(artifact_dir / "threshold_config.json", threshold_config)

    benchmark = _frontend_benchmark(test_metrics, class_names)
    metadata = {
        "model_version": model_version,
        "model_type": type(classifier).__name__,
        "classification_type": classification_type(task),
        "task": task,
        "created_at": created_at,
        "dataset_version": DATASET_VERSION,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_count": len(FEATURES),
        "classes": class_names,
        "training_rows": int(len(y_train)),
        "validation_rows": int(len(y_val)),
        "test_rows": int(len(y_test)),
        "seed": seed,
        "sampling_cap_per_class_per_split": max_rows_per_class,
        "benchmark": benchmark,
        "input_representation": "CICIoT2023 fixed-size packet-window feature rows",
        "live_flow_compatibility": "not_verified",
        "versions": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
        },
    }
    write_json(artifact_dir / "model_metadata.json", metadata)
    report = {
        "metadata": metadata,
        "split_summary": split_summary,
        "validation": validation_metrics,
        "test": test_metrics,
    }
    write_json(artifact_dir / "evaluation.json", report)
    return report
