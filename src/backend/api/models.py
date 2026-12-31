"""Model metadata endpoint."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from ..dependencies import get_inference_service
from ..schemas.common import ModelInfoResponse
from ..services import InferenceProvider

router = APIRouter(tags=["model"])


@router.get("/model/info", response_model=ModelInfoResponse)
def get_model_info(
    inference: Annotated[InferenceProvider, Depends(get_inference_service)],
) -> ModelInfoResponse:
    """Return metadata for the active model package or unconfigured status."""
    return inference.get_model_info()
