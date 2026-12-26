"""Phase 5 ML model health and evaluation metrics endpoint."""

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.db.models.auth import User
from app.services.ml_detector import ml_detector

router = APIRouter(prefix="/ml", tags=["ml"])


@router.get(
    "/status",
    summary="Return loaded ML model status, version, threshold, and test metrics",
)
def get_ml_status(_current_user: User = Depends(get_current_user)) -> dict[str, object]:
    """Expose Phase 5 model metadata and evaluation metrics from `metrics_v1.json`."""
    return ml_detector.get_status()
