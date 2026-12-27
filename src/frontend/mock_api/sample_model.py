"""Placeholder model metadata, benchmark figures and explanations for the mock API.

Nothing here is a measurement. The confusion matrix is invented, uses a round
1,000 samples per class so it cannot be mistaken for a real split, and every
other benchmark figure is computed from it so the page stays consistent.
"""

from __future__ import annotations

import random

BENIGN = "Benign"
FAMILIES = ["DDoS", "DoS", "Reconnaissance", "Web-based", "Brute force", "Spoofing", "Mirai"]
CLASSES = [BENIGN, *FAMILIES]
MODEL_VERSION = "sample-0.1"
SCHEMA_VERSION = "1.0"

# Rows are true classes, columns are predicted classes, both in CLASSES order.
CONFUSION = [
    [962, 2, 3, 14, 6, 3, 9, 1],
    [1, 951, 38, 2, 0, 0, 1, 7],
    [2, 46, 934, 5, 1, 1, 2, 9],
    [31, 4, 6, 872, 28, 22, 35, 2],
    [44, 0, 2, 47, 781, 73, 51, 2],
    [29, 1, 3, 41, 66, 803, 55, 2],
    [38, 2, 4, 52, 37, 29, 836, 2],
    [2, 11, 8, 1, 0, 0, 1, 977],
]

# feature -> (typical benign value, spread, mean |SHAP|)
FEATURES: dict[str, tuple[float, float, float]] = {
    "IAT": (0.084, 0.03, 0.312),
    "Rate": (42.0, 14.0, 0.271),
    "syn_flag_number": (0.03, 0.02, 0.204),
    "Header_Length": (310.0, 90.0, 0.187),
    "flow_duration": (12.4, 4.0, 0.151),
    "Tot size": (214.0, 60.0, 0.118),
    "ack_flag_number": (0.71, 0.12, 0.096),
    "rst_count": (0.4, 0.4, 0.081),
    "Std": (38.0, 12.0, 0.064),
    "Number": (9.5, 1.4, 0.047),
}

# family -> feature -> (multiplier on the benign value, SHAP push towards the class)
PROFILES: dict[str, dict[str, tuple[float, float]]] = {
    "DDoS": {"Rate": (92, 0.41), "IAT": (0.02, 0.33), "syn_flag_number": (28, 0.22), "ack_flag_number": (0.1, 0.07)},
    "DoS": {"Rate": (48, 0.37), "IAT": (0.05, 0.29), "syn_flag_number": (22, 0.15), "Tot size": (0.4, 0.08)},
    "Reconnaissance": {"rst_count": (34, 0.31), "flow_duration": (0.05, 0.21), "syn_flag_number": (25, 0.19)},
    "Web-based": {"Header_Length": (7, 0.26), "Tot size": (4.1, 0.2), "Std": (5.5, 0.16)},
    "Brute force": {"Number": (3.2, 0.24), "rst_count": (11, 0.19), "flow_duration": (0.3, 0.17)},
    "Spoofing": {"Header_Length": (0.3, 0.23), "IAT": (0.4, 0.17), "ack_flag_number": (0.3, 0.14)},
    "Mirai": {"Rate": (61, 0.38), "Header_Length": (0.2, 0.25), "Tot size": (2.6, 0.18), "IAT": (0.03, 0.12)},
}


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def benchmark() -> dict:
    total = sum(map(sum, CONFUSION))
    per_class = []
    for i, name in enumerate(CLASSES):
        support = sum(CONFUSION[i])
        predicted = sum(row[i] for row in CONFUSION)
        precision, recall = _ratio(CONFUSION[i][i], predicted), _ratio(CONFUSION[i][i], support)
        per_class.append(
            {
                "class": name,
                "precision": round(precision, 4),
                "recall": round(recall, 4),
                "f1": round(_ratio(2 * precision * recall, precision + recall), 4),
                "support": support,
            }
        )
    benign_support = sum(CONFUSION[0])
    attack_rows = CONFUSION[1:]
    missed = sum(row[0] for row in attack_rows)
    count = len(per_class)
    return {
        "dataset": "Sample data (no benchmark has been run)",
        "split": "None",
        "accuracy": round(sum(CONFUSION[i][i] for i in range(len(CLASSES))) / total, 4),
        "precision": round(sum(c["precision"] for c in per_class) / count, 4),
        "recall": round(sum(c["recall"] for c in per_class) / count, 4),
        "macro_f1": round(sum(c["f1"] for c in per_class) / count, 4),
        "false_positive_rate": round((benign_support - CONFUSION[0][0]) / benign_support, 4),
        "false_negative_rate": round(missed / sum(map(sum, attack_rows)), 4),
        "attack_recall": round(1 - missed / sum(map(sum, attack_rows)), 4),
        "per_class": per_class,
        "confusion_matrix": {"labels": CLASSES, "matrix": CONFUSION},
    }


def explainability(seed: int = 7) -> dict:
    rng = random.Random(seed)
    summary = []
    for feature, (_, _, importance) in FEATURES.items():
        points = []
        for _ in range(70):
            level = rng.random()
            direction = -1 if feature in {"IAT", "ack_flag_number", "flow_duration"} else 1
            shap = direction * (level - 0.42) * importance * 2.6 + rng.gauss(0, importance * 0.28)
            points.append({"shap_value": round(shap, 4), "feature_level": round(level, 3)})
        summary.append({"feature": feature, "points": points})
    return {
        "method": "SHAP (sample values)",
        "global_importance": [
            {"feature": name, "importance": importance} for name, (_, _, importance) in FEATURES.items()
        ],
        "summary": summary,
    }


def features_for(family: str, rng: random.Random) -> dict[str, float]:
    profile = PROFILES.get(family, {})
    values = {}
    for name, (typical, spread, _) in FEATURES.items():
        multiplier = profile.get(name, (1.0, 0.0))[0]
        values[name] = round(max(0.0, rng.gauss(typical, spread * 0.5)) * multiplier, 4)
    return values


def explanation_for(family: str, features: dict[str, float], rng: random.Random) -> dict:
    profile = PROFILES.get(family, {})
    contributions = []
    for name, (typical, _, _) in FEATURES.items():
        push = profile.get(name, (1.0, 0.0))[1]
        shap = push * rng.uniform(0.85, 1.12) if push else rng.uniform(-0.07, 0.03)
        contributions.append(
            {
                "feature": name,
                "value": features[name],
                "benign_reference": typical,
                "shap_value": round(shap, 4),
            }
        )
    contributions.sort(key=lambda c: abs(c["shap_value"]), reverse=True)
    return {"method": "SHAP (sample values)", "target_class": family, "contributions": contributions}


def model_info() -> dict:
    return {
        "model_version": MODEL_VERSION,
        "model_type": "None (mock API)",
        "classification_type": "8-class",
        "feature_schema_version": SCHEMA_VERSION,
        "dataset_version": "None (mock API)",
        "created_at": "2026-12-27T00:00:00Z",
        "classes": CLASSES,
        "benchmark": benchmark(),
        "explainability": explainability(),
    }
