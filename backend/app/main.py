"""FastAPI entrypoint for the SHADOWEYE backend (Phases 1–5)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.agent import router as agent_router
from app.api.v1.agents import router as agents_router
from app.api.v1.analytics import router as analytics_router
from app.api.v1.approvals import router as approvals_router
from app.api.v1.auth import router as auth_router
from app.api.v1.gateway import router as gateway_router
from app.api.v1.health import router as health_router
from app.api.v1.ml import router as ml_router
from app.api.v1.permissions import router as permissions_router
from app.core.config import settings
from app.services.ml_detector import ml_detector


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Load the Phase 5 ML model ONCE at startup (not on every request)."""
    ml_detector.load()
    yield


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application."""
    application = FastAPI(
        title=f"{settings.APP_NAME} API",
        version="0.7.0",
        description="Phase 7 — Security Monitoring, Analytics Dashboard, Events & Audit Logs",
        lifespan=lifespan,
    )

    # Explicit origins (no wildcard) and explicit headers required by Phase 4 auth.
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Agent-Key"],
    )

    # Public endpoint
    application.include_router(health_router, prefix="/api/v1")

    # Phase 4 Auth, Agent Registry & RBAC
    application.include_router(auth_router, prefix="/api/v1")
    application.include_router(agents_router, prefix="/api/v1")
    application.include_router(permissions_router, prefix="/api/v1")

    # Protected Gateway, HITL Approvals, ML Status, Analytics & AI Agent Sandbox
    application.include_router(gateway_router, prefix="/api/v1")
    application.include_router(approvals_router, prefix="/api/v1")
    application.include_router(ml_router, prefix="/api/v1")
    application.include_router(analytics_router, prefix="/api/v1")
    application.include_router(agent_router, prefix="/api/v1")

    return application


app = create_app()
