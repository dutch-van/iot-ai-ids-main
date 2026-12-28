"""Model package loader and inference execution service (textbook sections 4.7 & 5.5)."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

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
        created_at = datetime.fromisoformat(created_at_raw.replace("Z", "+00:00")) if created_at_raw else None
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
