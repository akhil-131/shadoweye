"""Centralized Phase 7 observability helpers for Security Events and Audit Logs.

Design rule:
- Logging should NEVER crash a user's main request if an optional field is missing.
- `audit_logs` NEVER stores passwords, JWTs, raw `se_...` agent keys, or raw
  `apv_...` approval tokens.
"""

import logging
from typing import Any
import uuid

from sqlalchemy.orm import Session

from app.db.models.auth import User
from app.db.models.observability import AuditLog, SecurityEvent

logger = logging.getLogger(__name__)


def record_audit_log(
    db: Session,
    *,
    action: str,
    resource_type: str,
    summary: str,
    actor_user: User | None = None,
    actor_email: str | None = None,
    actor_role: str | None = None,
    actor_agent_id: uuid.UUID | None = None,
    resource_id: str | None = None,
    status: str = "success",
    metadata: dict[str, Any] | None = None,
    ip_address: str | None = None,
    commit: bool = True,
) -> AuditLog | None:
    """Append one immutable record into `audit_logs`."""
    try:
        row = AuditLog(
            actor_user_id=actor_user.id if actor_user is not None else None,
            actor_email=(actor_user.email if actor_user is not None else actor_email),
            actor_role=(actor_user.role if actor_user is not None else actor_role),
            actor_agent_id=actor_agent_id,
            action=action[:80],
            resource_type=resource_type[:40],
            resource_id=str(resource_id)[:64] if resource_id is not None else None,
            status=status[:20],
            summary=summary,
            event_metadata=dict(metadata or {}),
            ip_address=ip_address[:45] if ip_address else None,
        )
        db.add(row)
        if commit:
            db.commit()
            db.refresh(row)
        return row
    except Exception as exc:
        logger.warning("Failed to record audit log (%s): %s", action, exc)
        if commit:
            db.rollback()
        return None


def record_security_event(
    db: Session,
    *,
    severity: str,
    event_type: str,
    message: str,
    tool_request_id: uuid.UUID | None = None,
    user_id: uuid.UUID | None = None,
    agent_id: uuid.UUID | None = None,
    tool_name: str | None = None,
    risk_score: float = 0.0,
    details: dict[str, Any] | None = None,
    commit: bool = True,
) -> SecurityEvent | None:
    """Append one security incident/alert row into `security_events`."""
    try:
        safe_severity = severity if severity in ("low", "medium", "high", "critical") else "medium"
        row = SecurityEvent(
            tool_request_id=tool_request_id,
            user_id=user_id,
            agent_id=agent_id,
            severity=safe_severity,
            event_type=event_type[:64],
            tool_name=tool_name[:100] if tool_name else None,
            risk_score=round(min(max(float(risk_score), 0.0), 1.0), 3),
            message=message,
            details=dict(details or {}),
        )
        db.add(row)
        if commit:
            db.commit()
            db.refresh(row)
        return row
    except Exception as exc:
        logger.warning("Failed to record security event (%s): %s", event_type, exc)
        if commit:
            db.rollback()
        return None


def classify_gateway_event(
    *,
    decision: str,
    rule_hits: list[str],
    output_warning: bool,
    risk_score: float,
) -> tuple[str, str] | None:
    """Map a gateway outcome to `(severity, event_type)`, or `None` for benign allows."""
    hits = set(rule_hits)

    # Critical: tampering or replay against HITL approval tokens.
    if "approval_payload_mismatch" in hits:
        return ("critical", "approval_payload_mismatch")
    if "approval_replay_blocked" in hits:
        return ("critical", "approval_replay_blocked")

    # High: path traversal, external email exfiltration, or high-risk prompt injection.
    if any("path_traversal" in h or "null_byte" in h or "absolute_path" in h or "symlink" in h for h in hits):
        return ("high", "path_traversal_blocked")
    if "policy_external_email_domain_blocked" in hits or "policy_sensitive_email_blocked" in hits:
        return ("high", "external_email_blocked")
    if ("ml_prompt_injection_flagged" in hits or any(h.startswith("prompt_override_") for h in hits)) and risk_score >= 0.70:
        return ("high", "prompt_injection_detected")

    # Medium: RBAC blocks, schema attacks, or indirect injection inside tool output.
    if "schema_validation_failed" in hits:
        return ("medium", "schema_attack_blocked")
    if "rbac_denied" in hits or "rbac_default_deny" in hits or "rbac_unknown_or_disabled_tool" in hits:
        return ("medium", "rbac_denied")
    if output_warning:
        return ("medium", "tool_output_injection_warning")

    # Low: HITL request queued (normal guarded workflow).
    if decision == "require_approval":
        return ("low", "hitl_approval_requested")

    # Any other unexpected block still gets logged so SOC never has blind spots.
    if decision == "block":
        return ("medium", "gateway_request_blocked")

    # Routine safe `allow` stays in `tool_requests` and `audit_logs` only.
    return None
