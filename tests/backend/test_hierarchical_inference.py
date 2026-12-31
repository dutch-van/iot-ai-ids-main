"""Contract tests for binary-then-family model orchestration."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pytest

from backend.services.inference import (
    UNRESOLVED_ATTACK_LABEL,
    HierarchicalInferenceService,
    InferenceError,
    InferenceResult,
    InferenceService,
    ModelNotReadyError,
)


class MockClassifier:
    def __init__(self, prediction: int, probabilities: list[float]) -> None:
        self.prediction = prediction
        self.probabilities = probabilities
        self.classes_ = list(range(len(probabilities)))

    def predict(self, features: np.ndarray) -> np.ndarray:
        return np.full(features.shape[0], self.prediction)

    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        return np.tile(self.probabilities, (features.shape[0], 1))


class IdentityPreprocessor:
    def transform(self, features: np.ndarray) -> np.ndarray:
        return features


class StubModel:
    def __init__(
        self,
        *,
        labels: dict[int, str],
        result: InferenceResult | None = None,
        schema_version: str = "1.0",
        feature_names: list[str] | None = None,
        load_ok: bool = True,
        load_error: str | None = None,
        error: Exception | None = None,
        task: str = "family",
    ) -> None:
        self.label_mapping = labels
        self.result = result
        self.feature_schema_version = schema_version
        self.feature_names = feature_names or ["feature"]
        self.load_ok = load_ok
        self.load_error = load_error
        self.error = error
        self.metadata: dict[str, Any] = {
            "task": task,
            "dataset_version": "synthetic",
            "created_at": "2026-12-30T12:00:00Z",
            "benchmark": {"fixture": True},
        }
        self.prediction_calls = 0

    @property
    def is_ready(self) -> bool:
        return self.load_ok

    @property
    def model_version(self) -> str:
        return "stub-model"

    def load(self) -> bool:
        return self.load_ok

    def predict(self, features: dict[str, float], schema_version: str) -> InferenceResult:
        self.prediction_calls += 1
        if self.error:
            raise self.error
        if self.result is None:
            raise AssertionError("Stub result was not configured")
        return self.result

def _result(
    label: str,
    *,
    attack: bool,
    confidence: float,
    probabilities: dict[str, float] | None,
) -> InferenceResult:
    return InferenceResult(
        predicted_class=label,
        is_attack=attack,
        confidence=confidence,
        probabilities=probabilities,
        model_version="stub-model",
        inference_latency_ms=1.0,
    )


def _write_mock_bundle(
    directory: Path,
    *,
    task: str,
    labels: dict[int, str],
    prediction: int,
    probabilities: list[float],
) -> Path:
    directory.mkdir()
    joblib.dump(MockClassifier(prediction, probabilities), directory / "classifier.joblib")
    joblib.dump(IdentityPreprocessor(), directory / "preprocessor.joblib")
    (directory / "label_mapping.json").write_text(
        json.dumps({str(index): label for index, label in labels.items()}),
        encoding="utf-8",
    )
    (directory / "feature_schema.json").write_text(
        json.dumps({"schema_version": "1.0", "features": ["feature"]}),
        encoding="utf-8",
    )
    (directory / "threshold_config.json").write_text(
        json.dumps({"attack_threshold": 0.5} if task == "binary" else {}),
        encoding="utf-8",
    )
    (directory / "model_metadata.json").write_text(
        json.dumps(
            {
                "task": task,
                "model_version": f"{task}-mock",
                "dataset_version": "synthetic",
            }
        ),
        encoding="utf-8",
    )
    return directory


def _service(binary_result: InferenceResult, family_result: InferenceResult | None = None) -> tuple[
    HierarchicalInferenceService, StubModel, StubModel
]:
    binary = StubModel(labels={0: "Benign", 1: "Attack"}, result=binary_result, task="binary")
    family = StubModel(
        labels={0: "Benign", 1: "DDoS", 2: "DoS"},
        result=family_result,
    )
    service = HierarchicalInferenceService(binary, family)
    assert service.load()
    return service, binary, family


def test_benign_binary_verdict_skips_family_model() -> None:
    service, binary, family = _service(
        _result("Benign", attack=False, confidence=0.91, probabilities={"Benign": 0.91, "Attack": 0.09}),
        _result("DDoS", attack=True, confidence=0.99, probabilities={"Benign": 0.01, "DDoS": 0.99}),
    )

    result = service.predict({"feature": 1.0}, "1.0")

    assert result.is_attack is False
    assert result.predicted_class == "Benign"
    assert result.confidence == 0.91
    assert result.model_version == service.model_version
    assert binary.prediction_calls == 1
    assert family.prediction_calls == 0


def test_attack_verdict_combines_stage_probabilities_and_confidence() -> None:
    service, _, family = _service(
        _result("Attack", attack=True, confidence=0.8, probabilities={"Benign": 0.2, "Attack": 0.8}),
        _result("DDoS", attack=True, confidence=0.7, probabilities={"Benign": 0.1, "DDoS": 0.7, "DoS": 0.2}),
    )

    result = service.predict({"feature": 1.0}, "1.0")

    assert result.is_attack is True
    assert result.predicted_class == "DDoS"
    assert result.confidence == 0.56
    assert result.probabilities == {
        "Benign": 0.2,
        "DDoS": 0.56,
        "DoS": 0.16,
        UNRESOLVED_ATTACK_LABEL: 0.08,
    }
    model_info = service.get_model_info()
    assert model_info.model_version == service.model_version
    assert model_info.classes[-1] == UNRESOLVED_ATTACK_LABEL
    assert model_info.benchmark is not None
    assert model_info.benchmark["component_model_versions"] == {
        "binary": "stub-model",
        "family": "stub-model",
    }
    assert family.prediction_calls == 1


def test_hierarchy_runs_mock_estimators_through_real_bundle_services(tmp_path: Path) -> None:
    binary_bundle = _write_mock_bundle(
        tmp_path / "binary",
        task="binary",
        labels={0: "Benign", 1: "Attack"},
        prediction=1,
        probabilities=[0.2, 0.8],
    )
    family_bundle = _write_mock_bundle(
        tmp_path / "family",
        task="family",
        labels={0: "Benign", 1: "DDoS", 2: "DoS"},
        prediction=1,
        probabilities=[0.1, 0.7, 0.2],
    )
    service = HierarchicalInferenceService(
        InferenceService(binary_bundle),
        InferenceService(family_bundle),
    )

    assert service.load()
    result = service.predict({"feature": 1.0}, "1.0")

    assert result.is_attack is True
    assert result.predicted_class == "DDoS"
    assert result.confidence == 0.56


def test_family_benign_output_never_cancels_binary_attack_verdict() -> None:
    service, _, _ = _service(
        _result("Attack", attack=True, confidence=0.8, probabilities={"Benign": 0.2, "Attack": 0.8}),
        _result("Benign", attack=False, confidence=0.8, probabilities={"Benign": 0.8, "DDoS": 0.2}),
    )

    result = service.predict({"feature": 1.0}, "1.0")

    assert result.is_attack is True
    assert result.predicted_class == UNRESOLVED_ATTACK_LABEL
    assert result.confidence == 0.64


def test_load_rejects_incompatible_feature_schema() -> None:
    binary = StubModel(labels={0: "Benign", 1: "Attack"}, task="binary")
    family = StubModel(labels={0: "Benign", 1: "DDoS"}, schema_version="2.0")
    service = HierarchicalInferenceService(binary, family)

    assert service.load() is False
    assert service.is_ready is False
    assert "feature schemas do not match" in (service.load_error or "")
    with pytest.raises(ModelNotReadyError):
        service.predict({"feature": 1.0}, "1.0")


def test_load_rejects_family_bundle_without_attack_classes() -> None:
    binary = StubModel(labels={0: "Benign", 1: "Attack"}, task="binary")
    family = StubModel(labels={0: "Benign"})
    service = HierarchicalInferenceService(binary, family)

    assert service.load() is False
    assert "at least one attack-family label" in (service.load_error or "")


def test_load_rejects_a_bundle_with_the_wrong_task_role() -> None:
    binary = StubModel(labels={0: "Benign", 1: "Attack"})
    family = StubModel(labels={0: "Benign", 1: "DDoS"})
    service = HierarchicalInferenceService(binary, family)

    assert service.load() is False
    assert "task='binary'" in (service.load_error or "")


def test_main_selects_hierarchical_service_when_binary_bundle_is_configured() -> None:
    from backend.config import Settings
    from backend.main import create_app

    app = create_app(
        Settings(
            database_url="sqlite:///:memory:",
            model_path="family-artifacts",
            binary_model_path="binary-artifacts",
            data_source="replay",
        )
    )
    try:
        assert isinstance(app.state.inference_service, HierarchicalInferenceService)
    finally:
        app.state.engine.dispose()


def test_family_model_failure_is_reported_without_fallback() -> None:
    service, _, family = _service(
        _result("Attack", attack=True, confidence=0.8, probabilities={"Benign": 0.2, "Attack": 0.8}),
    )
    family.error = RuntimeError("family model unavailable")

    with pytest.raises(InferenceError, match="family model unavailable"):
        service.predict({"feature": 1.0}, "1.0")


def test_attack_without_probabilities_uses_conservative_stage_confidence() -> None:
    service, _, _ = _service(
        _result("Attack", attack=True, confidence=0.8, probabilities=None),
        _result("DDoS", attack=True, confidence=0.6, probabilities=None),
    )

    result = service.predict({"feature": 1.0}, "1.0")

    assert result.is_attack is True
    assert result.confidence == 0.6
    assert result.probabilities is None


def test_invalid_probability_distribution_fails_explicitly() -> None:
    service, _, _ = _service(
        _result("Attack", attack=True, confidence=0.8, probabilities={"Benign": 0.2, "Attack": 0.8}),
        _result("DDoS", attack=True, confidence=0.7, probabilities={"Benign": 0.1, "DDoS": 0.6}),
    )

    with pytest.raises(InferenceError, match="probabilities do not sum to 1"):
        service.predict({"feature": 1.0}, "1.0")
