"""Phase 4-protected API endpoints for direct SHADOWEYE gateway execution and audit logs."""

from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_agent, get_current_user, require_roles
from app.db.models.auth import Agent, User
from app.db.models.tool_request import ToolRequest
from app.db.session import get_db
from app.schemas.gateway import (
    GatewayExecuteRequest,
    GatewayExecuteResponse,
    ToolRequestLogOut,
)
from app.services.gateway_service import intercept_and_execute

router = APIRouter(prefix="/gateway", tags=["gateway"])


class LogsClearResponse(BaseModel):
    """Response returned by DELETE /api/v1/gateway/logs."""

    deleted: int


@router.post(
    "/execute",
    response_model=GatewayExecuteResponse,
    responses={
        400: {"model": GatewayExecuteResponse, "description": "Invalid tool or schema"},
        401: {"description": "Missing or invalid JWT / X-Agent-Key"},
        403: {"model": GatewayExecuteResponse, "description": "Blocked by RBAC or policy engine"},
    },
    summary="Submit a tool call directly through SHADOWEYE (JWT + X-Agent-Key required)",
)
def execute_via_gateway(
    payload: GatewayExecuteRequest,
    current_user: User = Depends(get_current_user),
    current_agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Validate, scan, enforce DB RBAC + policy, execute (if allowed), output-scan, and log."""
    outcome = intercept_and_execute(
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        context_snippet=payload.context_snippet,
        db=db,
        user=current_user,
        agent=current_agent,
        source="gateway_api",
    )
    http_status = int(outcome.pop("http_status", 200))
    body = GatewayExecuteResponse(**outcome).model_dump()
    return JSONResponse(status_code=http_status, content=body)


@router.get(
    "/logs",
    response_model=list[ToolRequestLogOut],
    summary="List intercepted gateway decisions (admins see all; others see own)",
)
def get_gateway_logs(
    decision: Literal["allow", "block"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ToolRequest]:
    """Read audit log rows from `tool_requests`, scoped by user role."""
    stmt = select(ToolRequest)
    if current_user.role != "admin":
        stmt = stmt.where(ToolRequest.user_id == current_user.id)
    if decision is not None:
        stmt = stmt.where(ToolRequest.decision == decision)
    stmt = stmt.order_by(ToolRequest.created_at.desc()).limit(limit)
    return list(db.scalars(stmt).all())


@router.delete(
    "/logs",
    response_model=LogsClearResponse,
    summary="Clear all rows from the gateway audit logs table (admin only)",
)
def clear_gateway_logs(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> LogsClearResponse:
    """Delete all rows in `tool_requests` so admins can reset demos cleanly."""
    result = db.execute(delete(ToolRequest))
    db.commit()
    return LogsClearResponse(deleted=int(result.rowcount or 0))
