"""Health check endpoint for monitoring backend and database connectivity."""

import logging

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.session import get_db

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])


class HealthResponse(BaseModel):
    """Schema returned by GET /api/v1/health."""

    service: str
    status: str
    database: str


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {
            "model": HealthResponse,
            "description": "Database connection failed",
        }
    },
    summary="Check service and PostgreSQL connectivity",
)
def health_check(db: Session = Depends(get_db)) -> HealthResponse | JSONResponse:
    """Run `SELECT 1` against PostgreSQL to confirm end-to-end readiness."""
    try:
        db.execute(text("SELECT 1"))
        return HealthResponse(
            service=settings.APP_NAME,
            status="ok",
            database="connected",
        )
    except SQLAlchemyError as exc:
        logger.warning("Database health check failed: %s", exc)
        payload = HealthResponse(
            service=settings.APP_NAME,
            status="degraded",
            database="disconnected",
        )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
