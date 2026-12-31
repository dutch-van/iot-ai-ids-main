from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

SRC_ROOT = Path(__file__).resolve().parents[2] / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from backend.services.inference import InferenceService  # noqa: E402
from ml.data import ReservoirSampler, assign_file_splits, discover_source_files  # noqa: E402
from ml.schema import FEATURES, family_for_label, target_label  # noqa: E402
from ml.training import MODEL_NAMES, build_classifier, train_and_export  # noqa: E402


def test_label_taxonomy() -> None:
    assert target_label("Benign_Final", "binary") == "Benign"
    assert target_label("DDoS-ICMP_Flood", "binary") == "Attack"
    assert family_for_label("DictionaryBruteForce") == "Brute Force"
    assert family_for_label("VulnerabilityScan") == "Recon"
    assert family_for_label("Backdoor_Malware") == "Web-based"
    assert target_label("MITM-ArpSpoofing", "family") == "Spoofing"
    assert target_label("Mirai-udpplain", "fine") == "Mirai-udpplain"


def test_reservoir_is_bounded_and_reproducible() -> None:
    batch = np.arange(100, dtype=np.float32).reshape(-1, 1)
    first = ReservoirSampler(capacity=7, feature_count=1, seed=21)
    second = ReservoirSampler(capacity=7, feature_count=1, seed=21)
    first.add(batch[:13], sample_group="early")
    first.add(batch[13:], sample_group="late")
    second.add(batch, sample_group="all")

    assert first.seen == 100
    assert first.values.shape == (7, 1)
    assert first.sample_groups.shape == (7,)
    assert all(
        group == ("early" if value < 13 else "late")
        for value, group in zip(first.values[:, 0], first.sample_groups)
    )
    np.testing.assert_array_equal(first.values, second.values)
    assert len(np.unique(first.values)) == 7


def test_reference_model_families_fit_with_project_pipeline() -> None:
    rng = np.random.default_rng(42)
    features = rng.normal(size=(40, len(FEATURES)))
    labels = np.repeat([0, 1], 20)
    reference_models = ("adaboost", "gradient_boosting", "mlp")

    assert set(reference_models).issubset(MODEL_NAMES)
    for name in reference_models:
        classifier = build_classifier(name, seed=42)
        classifier.fit(features, labels)
        assert classifier.predict(features[:4]).shape == (4,)


def test_file_split_keeps_source_files_whole_and_singletons_in_train(tmp_path: Path) -> None:
    benign = tmp_path / "Benign_Final"
    attack = tmp_path / "DDoS-ICMP_Flood"
    single = tmp_path / "DictionaryBruteForce"
    for directory in (benign, attack, single):
        directory.mkdir()
    for index in range(4):
        (benign / f"benign-{index}.csv").touch()
    for index in range(4):
        (attack / f"attack-{index}.csv").touch()
    (single / "one.csv").touch()

    sources = discover_source_files(tmp_path, task="family")
    assignments = assign_file_splits(sources, seed=9)
    by_path = {source.path: assignments[source.path] for source in sources}

    assert set(by_path.values()).issubset({"train", "val", "test"})
    assert by_path[single / "one.csv"] == "train"
    assert len(by_path) == len(set(by_path))



def test_binary_splits_preserve_attack_family_coverage(tmp_path: Path) -> None:
    labels_and_counts = {
        "Benign_Final": 4,
        "DDoS-ICMP_Flood": 4,
        "DNS_Spoofing": 4,
        "DictionaryBruteForce": 1,
    }
    for label, count in labels_and_counts.items():
        folder = tmp_path / label
        folder.mkdir()
        for index in range(count):
            (folder / f"capture-{index}.csv").touch()

    family_sources = discover_source_files(tmp_path, task="family")
    binary_sources = discover_source_files(tmp_path, task="binary")
    family_assignments = assign_file_splits(family_sources, seed=42)
    binary_assignments = assign_file_splits(binary_sources, seed=42)

    # Binary label collapsing must not change the underlying family split.
    assert binary_assignments == family_assignments

    split_by_family: dict[str, set[str]] = {}
    for source in binary_sources:
        family = family_for_label(source.raw_label)
        split_by_family.setdefault(family, set()).add(binary_assignments[source.path])

    assert split_by_family["Benign"] == {"train", "val", "test"}
    assert split_by_family["DDoS"] == {"train", "val", "test"}
    assert split_by_family["Spoofing"] == {"train", "val", "test"}
    assert split_by_family["Brute Force"] == {"train"}


def _write_synthetic_dataset(root: Path) -> None:
    rng = np.random.default_rng(123)
    for label, center in (("Benign_Final", 0.0), ("DDoS-ICMP_Flood", 4.0)):
        folder = root / label
        folder.mkdir(parents=True)
        for file_index in range(4):
            values = rng.normal(loc=center, scale=0.35, size=(30, len(FEATURES)))
            frame = pd.DataFrame(values, columns=list(FEATURES))
            frame.to_csv(folder / f"{label}-{file_index}.csv", index=False)


def test_training_exports_backend_compatible_artifacts(tmp_path: Path) -> None:
    raw_dir = tmp_path / "raw"
    _write_synthetic_dataset(raw_dir)
    artifact_dir = tmp_path / "artifacts"

    report = train_and_export(
        data_dir=raw_dir,
        artifact_dir=artifact_dir,
        task="binary",
        model_name="decision_tree",
        max_rows_per_class=100,
        chunk_size=10,
        seed=5,
    )

    expected = {
        "classifier.joblib",
        "preprocessor.joblib",
        "label_mapping.json",
        "feature_schema.json",
        "threshold_config.json",
        "model_metadata.json",
    }
    assert expected.issubset({path.name for path in artifact_dir.iterdir()})
    assert report["metadata"]["classification_type"] == "binary"
    assert report["metadata"]["live_flow_compatibility"] == "not_verified"
    benchmark = report["metadata"]["benchmark"]
    assert benchmark["dataset"] == "CICIoT2023"
    assert benchmark["split"] == "source-file-grouped held-out test split"
    assert report["split_summary"]["split_grouping"] == "attack_family_then_binary_target"
    assert report["split_summary"]["file_counts_by_split_and_family"]["val"]["DDoS"] > 0
    assert report["split_summary"]["sampled_rows_by_split_and_family"]["test"]["DDoS"] > 0
    assert "macro_f1" in benchmark
    assert len(benchmark["per_class"]) == 2
    assert benchmark["confusion_matrix"]["labels"] == ["Benign", "Attack"]

    service = InferenceService(artifact_dir)
    assert service.load() is True
    features = {name: 0.0 for name in FEATURES}
    result = service.predict(features, schema_version="1.0")
    assert result.predicted_class in {"Benign", "Attack"}
    assert 0.0 <= result.confidence <= 1.0

    frontend_root = Path(__file__).resolve().parents[2] / "src" / "frontend"
    if str(frontend_root) not in sys.path:
        sys.path.insert(0, str(frontend_root))
    from services.schemas import ModelInfo

    frontend_model = ModelInfo.model_validate(service.get_model_info().model_dump())
    assert frontend_model.benchmark is not None
    assert frontend_model.benchmark.confusion_matrix is not None
    assert len(frontend_model.benchmark.per_class) == 2

    from fastapi.testclient import TestClient
    from backend.config import Settings
    from backend.main import create_app

    app = create_app(
        Settings(
            database_url="sqlite:///:memory:",
            model_path=str(artifact_dir),
            data_source="replay",
            IDS_OPERATOR_TOKEN="test-operator-token",
        )
    )
    payload = {
        "schema_version": "1.0",
        "flow_id": "synthetic-flow-001",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "protocol": "TCP",
        "source": {"ip": "192.0.2.10", "device_id": "iot-test-01"},
        "destination": {"ip": "192.0.2.20", "device_id": "server-test-01"},
        "packets": 12,
        "bytes": 840,
        "features": features,
    }
    with TestClient(app) as client:
        model_info = client.get("/model/info")
        response = client.post("/predict", json=payload)
    assert model_info.status_code == 200, model_info.text
    assert model_info.json()["benchmark"]["confusion_matrix"]["labels"] == ["Benign", "Attack"]
    assert response.status_code == 200, response.text
    assert response.json()["predicted_class"] in {"Benign", "Attack"}
