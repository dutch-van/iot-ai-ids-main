"""Dataset schema validation and data-quality reporting."""

from .validator import (
    DataQualityReport,
    FeatureSchemaSpec,
    ValidationResult,
    validate_dataframe,
)

__all__ = [
    "DataQualityReport",
    "FeatureSchemaSpec",
    "ValidationResult",
    "validate_dataframe",
]
