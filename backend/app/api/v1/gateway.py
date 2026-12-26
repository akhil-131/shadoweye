"""Phase 4/5-protected endpoints for gateway execution, dry-run ML analysis, and audit logs."""

from typing import Literal
import uuid

from fastapi import APIRouter, Depends, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_agent, get_current_user, require_roles
from app.db.models.auth import Agent, User
from app.db.models.threat_detection import ThreatDetection
from app.db.models.tool_request import ToolRequest
from app.db.session import get_db
from app.schemas.gateway import (
    GatewayAnalyzeRequest,
    GatewayAnalyzeResponse,
    GatewayExecuteRequest,
    GatewayExecuteResponse,
    ThreatDetectionOut,
    ToolRequestLogOut,
)
from app.services.gateway_service import intercept_and_execute
from app.services.scanner import scan_text

router = APIRouter(prefix="/gateway", tags=["gateway"])


class LogsClearResponse(BaseModel):
    """Response returned by DELETE /api/v1/gateway/logs."""

    deleted: int


def _build_analyze_explanation(scan: dict[str, object]) -> str:
    """Turn hybrid scan signals into a clear beginner-friendly explanation."""
    ml_prob = float(scan["ml_probability"])
    ml_flagged = bool(scan["ml_flagged"])
    rule_hits = list(scan["rule_hits"])
    detector = str(scan["detector_type"])

    if ml_flagged and rule_hits:
        return (
            f"Both layers flagged this text: regex rules ({', '.join(rule_hits)}) "
            f"and the ML classifier ({ml_prob * 100:.1f}% injection probability)."
        )
    if ml_flagged:
        return (
            f"No exact regex rule matched, but the ML classifier caught a paraphrased "
            f"or obfuscated injection ({ml_prob * 100:.1f}% probability)."
        )
    if rule_hits:
        return (
            f"Regex rules matched ({', '.join(rule_hits)}); "
            f"ML probability was {ml_prob * 100:.1f}%."
        )
    if detector == "rule_only":
        return "No regex rules matched (ML model is not loaded yet — run python ml/train.py)."
    return (
        f"Looks benign: no regex rules matched and ML probability is low "
        f"({ml_prob * 100:.1f}%)."
    )


@router.post(
    "/execute",
    response_model=GatewayExecuteResponse,
    responses={
        202: {"model": GatewayExecuteResponse, "description": "Paused pending HITL approval"},
        400: {"model": GatewayExecuteResponse, "description": "Invalid tool or schema"},
        401: {"description": "Missing or invalid JWT / X-Agent-Key"},
        403: {"model": GatewayExecuteResponse, "description": "Blocked by RBAC, policy, or approval check"},
        409: {"model": GatewayExecuteResponse, "description": "Approval replay, rejected, or expired"},
    },
    summary="Submit a tool call directly through SHADOWEYE (JWT + X-Agent-Key required)",
)
def execute_via_gateway(
    payload: GatewayExecuteRequest,
    current_user: User = Depends(get_current_user),
    current_agent: Agent = Depends(get_current_agent),
    db: Session = Depends(get_db),
) -> JSONResponse:
    """Validate, hybrid-scan, enforce RBAC + policy + HITL, execute, output-scan, and log."""
    outcome = intercept_and_execute(
        tool_name=payload.tool_name,
        arguments=payload.arguments,
        context_snippet=payload.context_snippet,
        db=db,
        user=current_user,
        agent=current_agent,
        source="gateway_api",
        approval_id=payload.approval_id,
        approval_token=payload.approval_token,
    )
    http_status = int(outcome.pop("http_status", 200))
    body = GatewayExecuteResponse(**outcome).model_dump(mode="json")
    return JSONResponse(status_code=http_status, content=body)


@router.post(
    "/analyze",
    response_model=GatewayAnalyzeResponse,
    summary="Dry-run hybrid Rule + ML prompt-injection scan (no tool executed)",
)
def analyze_prompt(
    payload: GatewayAnalyzeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> GatewayAnalyzeResponse:
    """Score text with regex rules + TF-IDF ML model without calling any tool."""
    scan = scan_text(payload.text, tool_risk_tier="low")

    if payload.save_log:
        row = ThreatDetection(
            tool_request_id=None,
            user_id=current_user.id,
            scan_stage="manual_analyze",
            detector_type=str(scan["detector_type"]),
            model_version=str(scan["model_version"]),
            is_flagged=bool(scan["is_suspicious"]),
            ml_probability=float(scan["ml_probability"]),
            combined_risk_score=float(scan["risk_score"]),
            matched_indicators=list(scan["matched_indicators"]),
            inference_latency_ms=float(scan["ml_latency_ms"]),
        )
        db.add(row)
        db.commit()

    return GatewayAnalyzeResponse(
        is_suspicious=bool(scan["is_suspicious"]),
        combined_risk_score=float(scan["risk_score"]),
        ml_probability=float(scan["ml_probability"]),
        ml_flagged=bool(scan["ml_flagged"]),
        model_version=str(scan["model_version"]),
        rule_hits=list(scan["rule_hits"]),
        ml_latency_ms=float(scan["ml_latency_ms"]),
        explanation=_build_analyze_explanation(scan),
    )


@router.get(
    "/threats",
    response_model=list[ThreatDetectionOut],
    summary="List recent ML/hybrid threat detections (admins see all; others see own)",
)
def get_threat_detections(
    flagged_only: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ThreatDetection]:
    """Read recent rows from `threat_detections`, scoped by user role."""
    stmt = select(ThreatDetection)
    if current_user.role != "admin":
        stmt = stmt.where(ThreatDetection.user_id == current_user.id)
    if flagged_only is True:
        stmt = stmt.where(ThreatDetection.is_flagged.is_(True))
    elif flagged_only is False:
        stmt = stmt.where(ThreatDetection.is_flagged.is_(False))
    stmt = stmt.order_by(ThreatDetection.created_at.desc()).limit(limit)
    return list(db.scalars(stmt).all())


@router.get(
    "/logs",
    response_model=list[ToolRequestLogOut],
    summary="List intercepted gateway decisions (admins see all; others see own)",
)
def get_gateway_logs(
    decision: Literal["allow", "block", "require_approval"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ToolRequestLogOut]:
    """Read audit log rows from `tool_requests`, enriched with max `ml_probability`."""
    stmt = select(ToolRequest)
    if current_user.role != "admin":
        stmt = stmt.where(ToolRequest.user_id == current_user.id)
    if decision is not None:
        stmt = stmt.where(ToolRequest.decision == decision)
    stmt = stmt.order_by(ToolRequest.created_at.desc()).limit(limit)
    rows = list(db.scalars(stmt).all())

    if not rows:
        return []

    # Fetch max ML probability per tool_request in a single query (avoids N+1 queries).
    req_ids: list[uuid.UUID] = [row.id for row in rows]
    ml_probs: dict[uuid.UUID, float] = {}
    prob_rows = db.execute(
        select(
            ThreatDetection.tool_request_id,
            func.max(ThreatDetection.ml_probability),
        )
        .where(ThreatDetection.tool_request_id.in_(req_ids))
        .group_by(ThreatDetection.tool_request_id)
    ).all()
    for tr_id, max_prob in prob_rows:
        if tr_id is not None and max_prob is not None:
            ml_probs[tr_id] = round(float(max_prob), 4)

    return [
        ToolRequestLogOut(
            id=row.id,
            user_id=row.user_id,
            agent_id=row.agent_id,
            user_role=row.user_role,
            agent_name=row.agent_name,
            tool_name=row.tool_name,
            arguments_sanitized=row.arguments_sanitized,
            decision=row.decision,
            risk_score=row.risk_score,
            ml_probability=ml_probs.get(row.id),
            rule_hits=row.rule_hits,
            output_warning=row.output_warning,
            reason=row.reason,
            source=row.source,
            latency_ms=row.latency_ms,
            created_at=row.created_at,
        )
        for row in rows
    ]


@router.delete(
    "/logs",
    response_model=LogsClearResponse,
    summary="Clear all rows from the gateway audit logs table (admin only)",
)
def clear_gateway_logs(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> LogsClearResponse:
    """Delete all rows in `tool_requests` (cascades to linked `threat_detections`)."""
    result = db.execute(delete(ToolRequest))
    db.commit()
    return LogsClearResponse(deleted=int(result.rowcount or 0))
