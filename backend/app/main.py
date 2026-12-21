"""FastAPI entrypoint for the SHADOWEYE backend (Phases 1–4)."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.agent import router as agent_router
from app.api.v1.agents import router as agents_router
from app.api.v1.auth import router as auth_router
from app.api.v1.gateway import router as gateway_router
from app.api.v1.health import router as health_router
from app.api.v1.permissions import router as permissions_router
from app.core.config import settings


def create_app() -> FastAPI:
    """Construct and configure the FastAPI application."""
    application = FastAPI(
        title=f"{settings.APP_NAME} API",
        version="0.4.0",
        description="Phase 4 — Authentication, Agent API Keys & DB-Backed RBAC",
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

    # Protected Gateway & AI Agent Sandbox
    application.include_router(gateway_router, prefix="/api/v1")
    application.include_router(agent_router, prefix="/api/v1")

    return application


app = create_app()
