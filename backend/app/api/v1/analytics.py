"""Phase 7 SOC analytics, security events, and append-only audit log endpoints.

All endpoints keep Neon DB round-trips lightweight by running SQL aggregations
(`func.count`, `func.avg`, `GROUP BY`, `CASE WHEN`) inside PostgreSQL instead
of loading entire tables into Python memory.
"""

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import User
from app.db.models.observability import AuditLog, SecurityEvent
from app.db.models.threat_detection import ThreatDetection
from app.db.models.tool_request import ToolRequest
from app.db.session import get_db

router = APIRouter(tags=["analytics"])


class SecurityEventOut(BaseModel):
    """Serialized row from `security_events`."""

    id: uuid.UUID
    tool_request_id: uuid.UUID | None
    user_id: uuid.UUID | None
    agent_id: uuid.UUID | None
    severity: str
    event_type: str
    tool_name: str | None
    risk_score: float
    message: str
    details: dict[str, Any]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SecurityEventsPage(BaseModel):
    total: int
    items: list[SecurityEventOut]


class AuditLogOut(BaseModel):
    """Serialized row from append-only `audit_logs`."""

    id: uuid.UUID
    actor_user_id: uuid.UUID | None
    actor_email: str | None
    actor_role: str | None
    actor_agent_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    status: str
    summary: str
    event_metadata: dict[str, Any]
    ip_address: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditLogsPage(BaseModel):
    total: int
    items: list[AuditLogOut]


@router.get(
    "/analytics/summary",
    summary="SQL-aggregated SOC KPIs and chart data (global for admin; user-scoped otherwise)",
)
def get_analytics_summary(
    days: int = Query(default=7, ge=1, le=30),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    """Return KPI counts, time series, tool usage, risk buckets, top rules, and activity."""
    is_admin = current_user.role == "admin"
    scope = "global" if is_admin else "user"

    now_utc = datetime.now(timezone.utc)
    start_date = (now_utc - timedelta(days=days - 1)).date()
    window_start = datetime(
        start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc
    )

    tr_filters = [ToolRequest.created_at >= window_start]
    td_filters = [ThreatDetection.created_at >= window_start, ThreatDetection.is_flagged.is_(True)]
    se_filters = [
        SecurityEvent.created_at >= window_start,
        SecurityEvent.severity.in_(("high", "critical")),
    ]
    ap_filters = [ApprovalRequest.status == "pending"]

    if not is_admin:
        tr_filters.append(ToolRequest.user_id == current_user.id)
        td_filters.append(ThreatDetection.user_id == current_user.id)
        se_filters.append(SecurityEvent.user_id == current_user.id)
        ap_filters.append(ApprovalRequest.requester_user_id == current_user.id)

    # 1. KPI summary via single SQL aggregation query
    kpi_row = db.execute(
        select(
            func.count(ToolRequest.id),
            func.sum(case((ToolRequest.decision == "allow", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "block", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "require_approval", 1), else_=0)),
            func.avg(ToolRequest.risk_score),
            func.avg(ToolRequest.latency_ms),
        ).where(*tr_filters)
    ).one()

    total_requests = int(kpi_row[0] or 0)
    allowed_requests = int(kpi_row[1] or 0)
    blocked_requests = int(kpi_row[2] or 0)
    approval_required_requests = int(kpi_row[3] or 0)
    avg_risk_score = round(float(kpi_row[4] or 0.0), 3)
    avg_latency_ms = round(float(kpi_row[5] or 0.0), 1)
    block_rate_pct = (
        round((blocked_requests / total_requests) * 100.0, 1)
        if total_requests > 0
        else 0.0
    )

    pending_approvals = int(
        db.scalar(select(func.count(ApprovalRequest.id)).where(*ap_filters)) or 0
    )
    flagged_threats = int(
        db.scalar(select(func.count(ThreatDetection.id)).where(*td_filters)) or 0
    )
    security_incidents = int(
        db.scalar(select(func.count(SecurityEvent.id)).where(*se_filters)) or 0
    )

    # 2. Requests over time (grouped by UTC date, zero-filled across the window)
    day_expr = func.date(ToolRequest.created_at)
    daily_rows = db.execute(
        select(
            day_expr,
            func.sum(case((ToolRequest.decision == "allow", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "block", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "require_approval", 1), else_=0)),
            func.count(ToolRequest.id),
        )
        .where(*tr_filters)
        .group_by(day_expr)
    ).all()

    daily_map: dict[str, dict[str, int]] = {}
    for dt_val, allow_c, block_c, req_c, tot_c in daily_rows:
        key = str(dt_val)
        daily_map[key] = {
            "allow": int(allow_c or 0),
            "block": int(block_c or 0),
            "require_approval": int(req_c or 0),
            "total": int(tot_c or 0),
        }

    requests_over_time = []
    for offset in range(days):
        day_str = (start_date + timedelta(days=offset)).isoformat()
        vals = daily_map.get(
            day_str, {"allow": 0, "block": 0, "require_approval": 0, "total": 0}
        )
        requests_over_time.append({"date": day_str, **vals})

    # 3. Decision breakdown
    decision_breakdown = [
        {"name": "allow", "value": allowed_requests},
        {"name": "block", "value": blocked_requests},
        {"name": "require_approval", "value": approval_required_requests},
    ]

    # 4. Tool usage & blocks by tool
    tool_rows = db.execute(
        select(
            ToolRequest.tool_name,
            func.sum(case((ToolRequest.decision == "allow", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "block", 1), else_=0)),
            func.sum(case((ToolRequest.decision == "require_approval", 1), else_=0)),
            func.count(ToolRequest.id),
        )
        .where(*tr_filters)
        .group_by(ToolRequest.tool_name)
        .order_by(func.count(ToolRequest.id).desc())
    ).all()
    tool_usage = [
        {
            "tool_name": str(name),
            "allow": int(allow_c or 0),
            "block": int(block_c or 0),
            "require_approval": int(req_c or 0),
            "total": int(tot_c or 0),
        }
        for name, allow_c, block_c, req_c, tot_c in tool_rows
    ]

    # 5. Risk score distribution (4 fixed buckets computed in SQL)
    bucket_row = db.execute(
        select(
            func.sum(case((ToolRequest.risk_score < 0.25, 1), else_=0)),
            func.sum(
                case(
                    ((ToolRequest.risk_score >= 0.25) & (ToolRequest.risk_score < 0.50), 1),
                    else_=0,
                )
            ),
            func.sum(
                case(
                    ((ToolRequest.risk_score >= 0.50) & (ToolRequest.risk_score < 0.75), 1),
                    else_=0,
                )
            ),
            func.sum(case((ToolRequest.risk_score >= 0.75, 1), else_=0)),
        ).where(*tr_filters)
    ).one()
    risk_distribution = [
        {"bucket": "0.0–0.25 (Low)", "count": int(bucket_row[0] or 0)},
        {"bucket": "0.25–0.50 (Moderate)", "count": int(bucket_row[1] or 0)},
        {"bucket": "0.50–0.75 (Elevated)", "count": int(bucket_row[2] or 0)},
        {"bucket": "0.75–1.00 (High)", "count": int(bucket_row[3] or 0)},
    ]

    # 6. Top 8 triggered rules across the selected window
    rule_counter: Counter[str] = Counter()
    hit_lists = db.scalars(select(ToolRequest.rule_hits).where(*tr_filters)).all()
    for hits in hit_lists:
        if isinstance(hits, list):
            for rule in hits:
                rule_counter[str(rule)] += 1
    top_triggered_rules = [
        {"rule": rule, "count": count} for rule, count in rule_counter.most_common(8)
    ]

    # 7. User activity summary
    if is_admin:
        user_rows = db.execute(
            select(
                User.email,
                User.role,
                func.count(ToolRequest.id),
                func.sum(case((ToolRequest.decision == "block", 1), else_=0)),
            )
            .join(ToolRequest, ToolRequest.user_id == User.id)
            .where(*tr_filters)
            .group_by(User.email, User.role)
            .order_by(func.count(ToolRequest.id).desc())
            .limit(10)
        ).all()
        user_activity = [
            {
                "email": str(email),
                "role": str(role),
                "total_requests": int(tot_c or 0),
                "blocked_requests": int(blk_c or 0),
            }
            for email, role, tot_c, blk_c in user_rows
        ]
    else:
        user_activity = [
            {
                "email": current_user.email,
                "role": current_user.role,
                "total_requests": total_requests,
                "blocked_requests": blocked_requests,
            }
        ]

    return {
        "scope": scope,
        "days": days,
        "kpis": {
            "total_requests": total_requests,
            "allowed_requests": allowed_requests,
            "blocked_requests": blocked_requests,
            "approval_required_requests": approval_required_requests,
            "block_rate_pct": block_rate_pct,
            "pending_approvals": pending_approvals,
            "flagged_threats": flagged_threats,
            "security_incidents": security_incidents,
            "avg_risk_score": avg_risk_score,
            "avg_latency_ms": avg_latency_ms,
        },
        "requests_over_time": requests_over_time,
        "decision_breakdown": decision_breakdown,
        "tool_usage": tool_usage,
        "risk_distribution": risk_distribution,
        "top_triggered_rules": top_triggered_rules,
        "user_activity": user_activity,
    }


@router.get(
    "/security/events",
    response_model=SecurityEventsPage,
    summary="List security events (admins see all; others see own)",
)
def list_security_events(
    severity: Literal["low", "medium", "high", "critical"] | None = Query(default=None),
    event_type: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SecurityEventsPage:
    """Return paginated security events ordered newest first."""
    filters = []
    if current_user.role != "admin":
        filters.append(SecurityEvent.user_id == current_user.id)
    if severity is not None:
        filters.append(SecurityEvent.severity == severity)
    if event_type:
        filters.append(SecurityEvent.event_type == event_type.strip())

    total = int(
        db.scalar(select(func.count(SecurityEvent.id)).where(*filters)) or 0
    )
    items = list(
        db.scalars(
            select(SecurityEvent)
            .where(*filters)
            .order_by(SecurityEvent.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return SecurityEventsPage(
        total=total,
        items=[SecurityEventOut.model_validate(item) for item in items],
    )


@router.get(
    "/audit-logs",
    response_model=AuditLogsPage,
    summary="List append-only audit logs (admin only; GET-only endpoint)",
)
def list_audit_logs(
    action: str | None = Query(default=None, max_length=80),
    resource_type: str | None = Query(default=None, max_length=40),
    status: Literal["success", "denied", "error"] | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> AuditLogsPage:
    """Return paginated immutable audit log rows (no PUT/PATCH/DELETE exposed)."""
    filters = []
    if action:
        filters.append(AuditLog.action == action.strip())
    if resource_type:
        filters.append(AuditLog.resource_type == resource_type.strip())
    if status is not None:
        filters.append(AuditLog.status == status)

    total = int(db.scalar(select(func.count(AuditLog.id)).where(*filters)) or 0)
    items = list(
        db.scalars(
            select(AuditLog)
            .where(*filters)
            .order_by(AuditLog.created_at.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    )
    return AuditLogsPage(
        total=total,
        items=[AuditLogOut.model_validate(item) for item in items],
    )
