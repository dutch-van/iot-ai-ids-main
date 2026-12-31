"""Model package loader and inference execution service (textbook sections 4.7 & 5.5)."""

from __future__ import annotations

import hashlib
import json
import math
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import joblib
import numpy as np

from ..logging_config import get_logger
from ..schemas.common import ModelInfoResponse

logger = get_logger("services.inference")

REQUIRED_ARTIFACTS = (
    "classifier.joblib",
    "preprocessor.joblib",
    "label_mapping.json",
    "feature_schema.json",
    "threshold_config.json",
    "model_metadata.json",
)
BENIGN_LABELS = {"benign", "normal", "legitimate"}


def _parse_created_at(value: str | None) -> datetime | None:
    if value is None:
        return None
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    return datetime.fromisoformat(normalized)


class InferenceError(Exception):
    """Base error for model loading or prediction failures."""


class ModelNotReadyError(InferenceError):
    """Raised when prediction is requested without a loaded model package."""


class SchemaMismatchError(InferenceError):
    """Raised when an incoming flow vector violates the model feature schema."""


@dataclass(frozen=True)
class InferenceResult:
    """Output produced by classifying a single flow feature vector."""

    predicted_class: str
    is_attack: bool
    confidence: float
    probabilities: dict[str, float] | None
    model_version: str
    inference_latency_ms: float


class ModelStage(Protocol):
    """Inference contract implemented by an individual model bundle."""

    feature_names: list[str]
    label_mapping: dict[int, str]
    metadata: dict[str, Any]
    load_error: str | None

    @property
    def is_ready(self) -> bool: ...

    @property
    def model_version(self) -> str: ...

    @property
    def feature_schema_version(self) -> str: ...

    def load(self) -> bool: ...

    def predict(self, features: dict[str, float], schema_version: str) -> InferenceResult: ...


class InferenceProvider(ModelStage, Protocol):
    """Contract implemented by single-model and composed inference services."""

    def get_model_info(self) -> ModelInfoResponse: ...


class InferenceService:
    """Loads a versioned model artifact bundle and performs validated predictions."""

    def __init__(self, artifact_dir: Path) -> None:
        self.artifact_dir = artifact_dir
        self.classifier: Any = None
        self.preprocessor: Any = None
        self.label_mapping: dict[int, str] = {}
        self.feature_names: list[str] = []
        self.feature_schema_version: str = "unconfigured"
        self.threshold_config: dict[str, Any] = {}
        self.metadata: dict[str, Any] = {}
        self.load_error: str | None = None
        self._loaded = False

    @property
    def is_ready(self) -> bool:
        """Return True when all required model artifacts are loaded."""
        return self._loaded

    @property
    def model_version(self) -> str:
        """Return active model version string."""
        return str(self.metadata.get("model_version", "unconfigured"))

    def load(self) -> bool:
        """Attempt to load the artifact bundle defined in textbook section 4.7."""
        missing = [name for name in REQUIRED_ARTIFACTS if not (self.artifact_dir / name).is_file()]
        if missing:
            self._loaded = False
            self.load_error = f"Missing model artifacts: {', '.join(missing)}"
            logger.warning(
                "Model artifact bundle incomplete",
                extra={"context": {"artifact_dir": str(self.artifact_dir), "missing": missing}},
            )
            return False

        try:
            self.classifier = joblib.load(self.artifact_dir / "classifier.joblib")
            self.preprocessor = joblib.load(self.artifact_dir / "preprocessor.joblib")
            raw_labels = json.loads((self.artifact_dir / "label_mapping.json").read_text(encoding="utf-8"))
            self.label_mapping = {int(k): str(v) for k, v in raw_labels.items()}

            schema_data = json.loads((self.artifact_dir / "feature_schema.json").read_text(encoding="utf-8"))
            self.feature_names = list(schema_data["features"])
            self.feature_schema_version = str(schema_data.get("schema_version", "1.0"))

            self.threshold_config = json.loads(
                (self.artifact_dir / "threshold_config.json").read_text(encoding="utf-8")
            )
            self.metadata = json.loads((self.artifact_dir / "model_metadata.json").read_text(encoding="utf-8"))
            self._loaded = True
            self.load_error = None
            logger.info(
                "Loaded model artifact bundle",
                extra={
                    "context": {
                        "model_version": self.model_version,
                        "schema_version": self.feature_schema_version,
                        "feature_count": len(self.feature_names),
                    }
                },
            )
            return True
        except Exception as exc:
            self._loaded = False
            self.load_error = f"Failed to load model artifacts: {exc}"
            logger.exception("Error while loading model artifacts")
            return False

    def get_model_info(self) -> ModelInfoResponse:
        """Return API representation of the loaded or unconfigured model."""
        created_at_raw = self.metadata.get("created_at")
        created_at = _parse_created_at(created_at_raw)
        classes = [self.label_mapping[idx] for idx in sorted(self.label_mapping)]
        return ModelInfoResponse(
            model_version=self.model_version,
            model_type=self.metadata.get("model_type"),
            classification_type=self.metadata.get("classification_type"),
            feature_schema_version=self.feature_schema_version,
            dataset_version=self.metadata.get("dataset_version"),
            created_at=created_at,
            classes=classes,
            benchmark=self.metadata.get("benchmark"),
            explainability=self.metadata.get("explainability"),
        )

    def _build_feature_vector(self, features: dict[str, float], schema_version: str) -> np.ndarray:
        if schema_version != self.feature_schema_version:
            raise SchemaMismatchError(
                f"Schema version mismatch: got {schema_version!r}, expected {self.feature_schema_version!r}"
            )
        missing = [name for name in self.feature_names if name not in features]
        if missing:
            raise SchemaMismatchError(f"Missing required features: {', '.join(missing)}")
        values = [float(features[name]) for name in self.feature_names]
        if not np.all(np.isfinite(values)):
            raise SchemaMismatchError("Feature vector contains non-finite values")
        return np.asarray([values], dtype=np.float64)

    def predict(self, features: dict[str, float], schema_version: str) -> InferenceResult:
        """Validate features, apply preprocessing, run model inference, and record latency."""
        if not self._loaded:
            raise ModelNotReadyError(self.load_error or "Model artifacts are not loaded")

        vector = self._build_feature_vector(features, schema_version)
        start = time.perf_counter()
        try:
            transformed = self.preprocessor.transform(vector)
            raw_pred = self.classifier.predict(transformed)[0]
            probabilities: dict[str, float] | None = None
            confidence = 1.0

            if hasattr(self.classifier, "predict_proba"):
                proba_row = self.classifier.predict_proba(transformed)[0]
                classes = getattr(self.classifier, "classes_", list(range(len(proba_row))))
                probabilities = {
                    self.label_mapping.get(int(cls), str(cls)): round(float(prob), 6)
                    for cls, prob in zip(classes, proba_row, strict=False)
                }
                confidence = max(probabilities.values()) if probabilities else 1.0
                # Support binary threshold override from threshold_config.json when present
                attack_threshold = self.threshold_config.get("attack_threshold")
                if attack_threshold is not None and len(probabilities) == 2:
                    attack_label = next(
                        (label for label in probabilities if label.lower() not in BENIGN_LABELS),
                        None,
                    )
                    benign_label = next(
                        (label for label in probabilities if label.lower() in BENIGN_LABELS),
                        None,
                    )
                    if attack_label and benign_label:
                        if probabilities[attack_label] >= float(attack_threshold):
                            predicted_class = attack_label
                            confidence = probabilities[attack_label]
                        else:
                            predicted_class = benign_label
                            confidence = probabilities[benign_label]
                    else:
                        predicted_class = self.label_mapping.get(int(raw_pred), str(raw_pred))
                else:
                    predicted_class = self.label_mapping.get(int(raw_pred), str(raw_pred))
            else:
                predicted_class = self.label_mapping.get(int(raw_pred), str(raw_pred))
        except InferenceError:
            raise
        except Exception as exc:
            logger.exception("Model inference failed")
            raise InferenceError(f"Inference failed: {exc}") from exc

        latency_ms = round((time.perf_counter() - start) * 1000.0, 3)
        is_attack = predicted_class.strip().lower() not in BENIGN_LABELS
        return InferenceResult(
            predicted_class=predicted_class,
            is_attack=is_attack,
            confidence=confidence,
            probabilities=probabilities,
            model_version=self.model_version,
            inference_latency_ms=latency_ms,
        )


UNRESOLVED_ATTACK_LABEL = "Attack (family unresolved)"


class HierarchicalInferenceService:
    """Apply binary detection first, then classify detected attacks by family."""

    def __init__(self, binary_model: ModelStage, family_model: ModelStage) -> None:
        self.binary_model = binary_model
        self.family_model = family_model
        self._loaded = False
        self._model_version = "unconfigured"
        self.feature_schema_version = "unconfigured"
        self.feature_names: list[str] = []
        self.label_mapping: dict[int, str] = {}
        self.metadata: dict[str, Any] = {}
        self.load_error: str | None = None

    @property
    def is_ready(self) -> bool:
        return self._loaded

    @property
    def model_version(self) -> str:
        return self._model_version

    def load(self) -> bool:
        """Load both bundles and reject incompatible model contracts."""
        self._loaded = False
        self.metadata = {}
        self._model_version = "unconfigured"

        binary_loaded = self.binary_model.load()
        family_loaded = self.family_model.load()
        load_errors = []
        if not binary_loaded:
            load_errors.append(f"binary model: {self.binary_model.load_error or 'load failed'}")
        if not family_loaded:
            load_errors.append(f"family model: {self.family_model.load_error or 'load failed'}")
        if load_errors:
            self.load_error = "; ".join(load_errors)
            logger.error("Hierarchical model bundle is not ready", extra={"context": {"error": self.load_error}})
            return False

        if self.binary_model.metadata.get("task") != "binary":
            self.load_error = "Binary bundle metadata must declare task='binary'"
            logger.error("Hierarchical binary bundle role is invalid", extra={"context": {"error": self.load_error}})
            return False
        if self.family_model.metadata.get("task") != "family":
            self.load_error = "Family bundle metadata must declare task='family'"
            logger.error("Hierarchical family bundle role is invalid", extra={"context": {"error": self.load_error}})
            return False

        if (
            self.binary_model.feature_schema_version != self.family_model.feature_schema_version
            or self.binary_model.feature_names != self.family_model.feature_names
        ):
            self.load_error = "Binary and family model feature schemas do not match"
            logger.error("Hierarchical model schema mismatch", extra={"context": {"error": self.load_error}})
            return False

        binary_labels = list(self.binary_model.label_mapping.values())
        benign_binary_labels = [label for label in binary_labels if label.strip().lower() in BENIGN_LABELS]
        attack_binary_labels = [label for label in binary_labels if label.strip().lower() not in BENIGN_LABELS]
        if len(benign_binary_labels) != 1 or len(attack_binary_labels) != 1:
            self.load_error = "Binary model must define exactly one benign and one attack label"
            logger.error("Hierarchical binary labels are invalid", extra={"context": {"error": self.load_error}})
            return False

        if not any(label.strip().lower() not in BENIGN_LABELS for label in self.family_model.label_mapping.values()):
            self.load_error = "Family model must define at least one attack-family label"
            logger.error("Hierarchical family labels are invalid", extra={"context": {"error": self.load_error}})
            return False

        if (
            self.binary_model.metadata.get("dataset_version")
            and self.family_model.metadata.get("dataset_version")
            and self.binary_model.metadata["dataset_version"] != self.family_model.metadata["dataset_version"]
        ):
            self.load_error = "Binary and family models declare different dataset versions"
            logger.error("Hierarchical model dataset mismatch", extra={"context": {"error": self.load_error}})
            return False

        self.feature_schema_version = self.binary_model.feature_schema_version
        self.feature_names = list(self.binary_model.feature_names)
        self.label_mapping = dict(self.family_model.label_mapping)
        if any(label.strip().lower() in BENIGN_LABELS for label in self.label_mapping.values()):
            self.label_mapping[max(self.label_mapping, default=-1) + 1] = UNRESOLVED_ATTACK_LABEL

        component_versions = {
            "binary": self.binary_model.model_version,
            "family": self.family_model.model_version,
        }
        version_digest = hashlib.sha256(
            f"{component_versions['binary']}\0{component_versions['family']}".encode()
        ).hexdigest()[:20]
        self._model_version = f"hier-{version_digest}"
        self.metadata = {
            "model_version": self._model_version,
            "model_type": "HierarchicalInferenceService",
            "classification_type": "hierarchical",
            "feature_schema_version": self.feature_schema_version,
            "dataset_version": self.family_model.metadata.get("dataset_version"),
            "created_at": self.family_model.metadata.get("created_at"),
            "component_model_versions": component_versions,
            "benchmark": {
                "binary": self.binary_model.metadata.get("benchmark"),
                "family": self.family_model.metadata.get("benchmark"),
                "component_model_versions": component_versions,
            },
        }
        self._loaded = True
        self.load_error = None
        logger.info(
            "Loaded hierarchical model bundles",
            extra={"context": {"model_version": self.model_version, "component_model_versions": component_versions}},
        )
        return True

    def get_model_info(self) -> ModelInfoResponse:
        """Return metadata for both stages and the final output classes."""
        created_at_raw = self.metadata.get("created_at")
        created_at = _parse_created_at(created_at_raw)
        classes = [self.label_mapping[idx] for idx in sorted(self.label_mapping)]
        return ModelInfoResponse(
            model_version=self.model_version,
            model_type=self.metadata.get("model_type"),
            classification_type=self.metadata.get("classification_type"),
            feature_schema_version=self.feature_schema_version,
            dataset_version=self.metadata.get("dataset_version"),
            created_at=created_at,
            classes=classes,
            benchmark=self.metadata.get("benchmark"),
        )

    def predict(self, features: dict[str, float], schema_version: str) -> InferenceResult:
        """Use binary confidence for the verdict and family output only for attacks."""
        if not self._loaded:
            raise ModelNotReadyError(self.load_error or "Hierarchical model artifacts are not loaded")

        start = time.perf_counter()
        try:
            binary_result = self.binary_model.predict(features, schema_version)
            self._validate_stage_result(binary_result, self.binary_model.label_mapping, "binary")
            if not binary_result.is_attack:
                return InferenceResult(
                    predicted_class=binary_result.predicted_class,
                    is_attack=False,
                    confidence=binary_result.confidence,
                    probabilities=binary_result.probabilities,
                    model_version=self.model_version,
                    inference_latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
                )

            family_result = self.family_model.predict(features, schema_version)
            self._validate_stage_result(family_result, self.family_model.label_mapping, "family")
            family_is_benign = family_result.predicted_class.strip().lower() in BENIGN_LABELS
            predicted_class = UNRESOLVED_ATTACK_LABEL if family_is_benign else family_result.predicted_class
            probabilities = self._combine_probabilities(
                binary_result.probabilities,
                family_result.probabilities,
            )
            confidence = (
                probabilities.get(predicted_class, 0.0)
                if probabilities is not None
                else min(binary_result.confidence, family_result.confidence)
            )
            return InferenceResult(
                predicted_class=predicted_class,
                is_attack=True,
                confidence=confidence,
                probabilities=probabilities,
                model_version=self.model_version,
                inference_latency_ms=round((time.perf_counter() - start) * 1000.0, 3),
            )
        except InferenceError:
            raise
        except Exception as exc:
            logger.exception("Hierarchical inference failed")
            raise InferenceError(f"Hierarchical inference failed: {exc}") from exc

    @staticmethod
    def _validate_stage_result(
        result: InferenceResult,
        label_mapping: dict[int, str],
        stage: str,
    ) -> None:
        known_labels = {label.strip().casefold() for label in label_mapping.values()}
        predicted_label = result.predicted_class.strip()
        if predicted_label.casefold() not in known_labels:
            raise InferenceError(f"{stage.capitalize()} model returned an unknown class: {predicted_label!r}")
        label_is_attack = predicted_label.casefold() not in BENIGN_LABELS
        if result.is_attack != label_is_attack:
            raise InferenceError(f"{stage.capitalize()} model returned an inconsistent attack decision")

    @staticmethod
    def _combine_probabilities(
        binary_probabilities: dict[str, float] | None,
        family_probabilities: dict[str, float] | None,
    ) -> dict[str, float] | None:
        if binary_probabilities is None or family_probabilities is None:
            return None
        for stage, probabilities in (
            ("binary", binary_probabilities),
            ("family", family_probabilities),
        ):
            if not probabilities or any(
                not math.isfinite(value) or value < 0.0 or value > 1.0
                for value in probabilities.values()
            ):
                raise InferenceError(f"{stage.capitalize()} model returned invalid class probabilities")
            if not math.isclose(sum(probabilities.values()), 1.0, rel_tol=0.0, abs_tol=1e-4):
                raise InferenceError(f"{stage.capitalize()} model probabilities do not sum to 1")

        binary_benign_probability = sum(
            probability
            for label, probability in binary_probabilities.items()
            if label.strip().lower() in BENIGN_LABELS
        )
        binary_attack_probability = sum(
            probability
            for label, probability in binary_probabilities.items()
            if label.strip().lower() not in BENIGN_LABELS
        )
        family_benign_probability = sum(
            probability
            for label, probability in family_probabilities.items()
            if label.strip().lower() in BENIGN_LABELS
        )

        combined = {"Benign": round(binary_benign_probability, 6)}
        for label, probability in family_probabilities.items():
            if label.strip().lower() not in BENIGN_LABELS:
                combined[label] = round(binary_attack_probability * probability, 6)
        if family_benign_probability:
            combined[UNRESOLVED_ATTACK_LABEL] = round(
                binary_attack_probability * family_benign_probability,
                6,
            )
        return combined
