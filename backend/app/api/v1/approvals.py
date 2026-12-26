"""Phase 6 Human-in-the-Loop (HITL) approval queue API endpoints."""

from datetime import datetime
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import Agent, User
from app.db.session import get_db
from app.services.approval_service import (
    ApprovalError,
    decide_approval,
    expire_overdue_pending_approvals,
)
from app.services.gateway_service import intercept_and_execute
from app.services.observability_service import record_audit_log

router = APIRouter(prefix="/approvals", tags=["approvals"])

ApprovalStatusLiteral = Literal["pending", "approved", "rejected", "expired", "consumed"]


class ApprovalOut(BaseModel):
    """Safe serialized approval request (never exposes `token_hash` or raw tokens)."""

    id: uuid.UUID
    tool_request_id: uuid.UUID
    requester_user_id: uuid.UUID
    agent_id: uuid.UUID
    agent_name: str
    requester_email: str
    tool_name: str
    arguments_payload: dict[str, Any]
    payload_hash: str
    status: str
    risk_score: float
    reason: str
    reviewer_id: uuid.UUID | None
    reviewer_comment: str | None
    expires_at: datetime
    decided_at: datetime | None
    consumed_at: datetime | None
    created_at: datetime


class ApprovalDecisionRequest(BaseModel):
    """Strict payload for POST /api/v1/approvals/{approval_id}/decide."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    comment: str | None = Field(default=None, max_length=1000)
    execute_now: bool = False


class ApprovalDecisionResponse(BaseModel):
    """Response after approving or rejecting an approval request."""

    approval: ApprovalOut
    approval_token: str | None = None
    execution: dict[str, Any] | None = None


def _serialize_approval(
    approval: ApprovalRequest,
    agent_name: str,
    requester_email: str,
) -> ApprovalOut:
    return ApprovalOut(
        id=approval.id,
        tool_request_id=approval.tool_request_id,
        requester_user_id=approval.requester_user_id,
        agent_id=approval.agent_id,
        agent_name=agent_name,
        requester_email=requester_email,
        tool_name=approval.tool_name,
        arguments_payload=approval.arguments_payload,
        payload_hash=approval.payload_hash,
        status=approval.status,
        risk_score=approval.risk_score,
        reason=approval.reason,
        reviewer_id=approval.reviewer_id,
        reviewer_comment=approval.reviewer_comment,
        expires_at=approval.expires_at,
        decided_at=approval.decided_at,
        consumed_at=approval.consumed_at,
        created_at=approval.created_at,
    )


def _fetch_approval_out(db: Session, approval: ApprovalRequest) -> ApprovalOut:
    agent = db.get(Agent, approval.agent_id)
    requester = db.get(User, approval.requester_user_id)
    return _serialize_approval(
        approval,
        agent_name=agent.name if agent else "unknown-agent",
        requester_email=requester.email if requester else "unknown-user",
    )


@router.get(
    "",
    response_model=list[ApprovalOut],
    summary="List HITL approval requests (admins see all; others see own)",
)
def list_approvals(
    approval_status: ApprovalStatusLiteral | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ApprovalOut]:
    """Auto-expire overdue pending items, then return matching approvals newest first."""
    expire_overdue_pending_approvals(db)

    stmt = (
        select(ApprovalRequest, Agent.name, User.email)
        .join(Agent, ApprovalRequest.agent_id == Agent.id)
        .join(User, ApprovalRequest.requester_user_id == User.id)
    )
    if current_user.role != "admin":
        stmt = stmt.where(ApprovalRequest.requester_user_id == current_user.id)
    if approval_status is not None:
        stmt = stmt.where(ApprovalRequest.status == approval_status)
    stmt = stmt.order_by(ApprovalRequest.created_at.desc()).limit(limit)

    rows = db.execute(stmt).all()
    return [
        _serialize_approval(approval, agent_name=agent_name, requester_email=email)
        for approval, agent_name, email in rows
    ]


@router.get(
    "/{approval_id}",
    response_model=ApprovalOut,
    summary="Fetch a single HITL approval request (owner or admin)",
)
def get_approval_detail(
    approval_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApprovalOut:
    expire_overdue_pending_approvals(db)
    approval = db.get(ApprovalRequest, approval_id)
    if approval is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Approval request not found.",
        )
    if current_user.role != "admin" and approval.requester_user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this approval request.",
        )
    return _fetch_approval_out(db, approval)


@router.post(
    "/{approval_id}/decide",
    response_model=ApprovalDecisionResponse,
    summary="Approve or reject a pending HITL approval request (owner or admin)",
)
def decide_approval_endpoint(
    approval_id: uuid.UUID,
    payload: ApprovalDecisionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ApprovalDecisionResponse:
    """Atomically decide an approval request and optionally execute immediately."""
    try:
        approval, raw_token = decide_approval(
            db=db,
            approval_id=approval_id,
            reviewer=current_user,
            decision=payload.decision,
            comment=payload.comment,
        )
    except ApprovalError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail=exc.message,
        ) from exc

    # Never log the raw `apv_...` approval token in audit metadata!
    record_audit_log(
        db,
        action=f"approval.{'approved' if payload.decision == 'approve' else 'rejected'}",
        resource_type="approval",
        resource_id=str(approval.id),
        status="success" if payload.decision == "approve" else "denied",
        summary=f"HITL approval {payload.decision}d for tool '{approval.tool_name}'",
        actor_user=current_user,
        actor_agent_id=approval.agent_id,
        metadata={"tool_name": approval.tool_name, "execute_now": payload.execute_now},
    )

    if payload.decision == "approve" and payload.execute_now and raw_token is not None:
        requester = db.get(User, approval.requester_user_id)
        agent = db.get(Agent, approval.agent_id)
        if requester is None or agent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Original requester or agent no longer exists.",
            )

        execution = intercept_and_execute(
            tool_name=approval.tool_name,
            arguments=approval.arguments_payload,
            context_snippet=f"One-click HITL execution for approval {approval.id}",
            db=db,
            user=requester,
            agent=agent,
            source="hitl_execute",
            approval_id=approval.id,
            approval_token=raw_token,
        )
        # Re-read approval so the returned status reflects `consumed`!
        db.refresh(approval)
        execution_clean = {k: v for k, v in execution.items() if k != "http_status"}
        if execution_clean.get("expires_at") is not None:
            execution_clean["expires_at"] = execution_clean["expires_at"].isoformat()
        return ApprovalDecisionResponse(
            approval=_fetch_approval_out(db, approval),
            approval_token=None,
            execution=execution_clean,
        )

    return ApprovalDecisionResponse(
        approval=_fetch_approval_out(db, approval),
        approval_token=raw_token if payload.decision == "approve" else None,
        execution=None,
    )
