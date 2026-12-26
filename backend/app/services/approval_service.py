"""Phase 6 HITL Approval Service: canonical hashing, one-time tokens & atomic replay protection.

Key security guarantees implemented here:
1. Canonical Payload Hash (`compute_payload_hash`):
   Serializes `{requester_user_id, agent_id, tool_name, arguments}` with
   `sort_keys=True` and compact separators so key ordering never changes the
   SHA-256 digest. If a caller later alters even one character of an argument
   (bait-and-switch attack), hash comparison fails immediately.
2. One-Time Approval Token (`apv_...`):
   Generated with `secrets.token_urlsafe(32)` (256 bits of entropy). Only its
   SHA-256 `token_hash` is stored in PostgreSQL; the raw token is returned ONCE.
3. Atomic DB State Transitions (`UPDATE ... WHERE status=... AND expires_at > now`):
   Prevents race conditions, double-approvals, and replay attacks even if two
   requests hit the API at the exact same millisecond.
"""

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from typing import Any, Literal
import uuid

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import Agent, User


class ApprovalError(Exception):
    """Structured security error carrying HTTP status code and audit rule hit."""

    def __init__(self, status_code: int, rule_hit: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.rule_hit = rule_hit
        self.message = message


def hash_approval_token(raw_token: str) -> str:
    """Return the hex-encoded SHA-256 digest of a raw `apv_...` approval token."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_approval_token() -> tuple[str, str]:
    """Generate a high-entropy one-time approval token and return `(raw_token, token_hash)`."""
    raw_token = f"apv_{secrets.token_urlsafe(32)}"
    return raw_token, hash_approval_token(raw_token)


def compute_payload_hash(
    requester_user_id: uuid.UUID,
    agent_id: uuid.UUID,
    tool_name: str,
    arguments: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 hash of the exact tool invocation payload.

    WHY `sort_keys=True`?
    In Python/JSON, `{"a": 1, "b": 2}` and `{"b": 2, "a": 1}` mean the exact same
    thing, yet their raw strings differ. Sorting keys and removing extra spaces
    guarantees identical logical payloads always produce the exact same hash.
    """
    canonical_obj = {
        "requester_user_id": str(requester_user_id),
        "agent_id": str(agent_id),
        "tool_name": tool_name,
        "arguments": arguments,
    }
    canonical_json = json.dumps(
        canonical_obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def expire_overdue_pending_approvals(db: Session) -> int:
    """Mark overdue `pending` approval rows as `expired` in PostgreSQL."""
    now_utc = datetime.now(timezone.utc)
    result = db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.status == "pending",
            ApprovalRequest.expires_at <= now_utc,
        )
        .values(status="expired")
    )
    changed = int(result.rowcount or 0)
    if changed > 0:
        db.commit()
    return changed


def create_approval_request(
    *,
    db: Session,
    tool_request_id: uuid.UUID,
    requester_user_id: uuid.UUID,
    agent_id: uuid.UUID,
    tool_name: str,
    arguments: dict[str, Any],
    risk_score: float,
    reason: str,
) -> ApprovalRequest:
    """Create a new `pending` HITL approval request (caller commits the transaction)."""
    payload_hash = compute_payload_hash(
        requester_user_id=requester_user_id,
        agent_id=agent_id,
        tool_name=tool_name,
        arguments=arguments,
    )
    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=settings.APPROVAL_TTL_SECONDS
    )

    approval = ApprovalRequest(
        tool_request_id=tool_request_id,
        requester_user_id=requester_user_id,
        agent_id=agent_id,
        tool_name=tool_name[:100],
        arguments_payload=arguments,
        payload_hash=payload_hash,
        token_hash=None,
        status="pending",
        risk_score=round(min(max(risk_score, 0.0), 1.0), 3),
        reason=reason,
        expires_at=expires_at,
    )
    db.add(approval)
    return approval


def decide_approval(
    *,
    db: Session,
    approval_id: uuid.UUID,
    reviewer: User,
    decision: Literal["approve", "reject"],
    comment: str | None = None,
) -> tuple[ApprovalRequest, str | None]:
    """Atomically approve or reject a pending HITL approval request.

    Returns `(updated_approval, raw_token_or_None)`.
    """
    approval = db.get(ApprovalRequest, approval_id)
    if approval is None:
        raise ApprovalError(404, "approval_not_found", "Approval request not found.")

    # Authorization: only admins or the requester who owns the request may decide.
    if reviewer.role != "admin" and approval.requester_user_id != reviewer.id:
        raise ApprovalError(
            403,
            "approval_unauthorized_reviewer",
            "You do not have permission to decide this approval request.",
        )

    now_utc = datetime.now(timezone.utc)
    # Normalize naive datetimes from any non-UTC dialect just in case.
    expires_at = (
        approval.expires_at
        if approval.expires_at.tzinfo is not None
        else approval.expires_at.replace(tzinfo=timezone.utc)
    )

    if approval.status == "pending" and expires_at <= now_utc:
        db.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.id == approval_id,
                ApprovalRequest.status == "pending",
            )
            .values(status="expired")
        )
        db.commit()
        raise ApprovalError(409, "approval_expired", "Approval request has expired.")

    clean_comment = comment.strip() if comment else None

    if decision == "approve":
        raw_token, token_hash = generate_approval_token()
        update_result = db.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.id == approval_id,
                ApprovalRequest.status == "pending",
                ApprovalRequest.expires_at > now_utc,
            )
            .values(
                status="approved",
                reviewer_id=reviewer.id,
                reviewer_comment=clean_comment,
                decided_at=now_utc,
                token_hash=token_hash,
            )
        )
    else:
        raw_token = None
        update_result = db.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.id == approval_id,
                ApprovalRequest.status == "pending",
                ApprovalRequest.expires_at > now_utc,
            )
            .values(
                status="rejected",
                reviewer_id=reviewer.id,
                reviewer_comment=clean_comment,
                decided_at=now_utc,
            )
        )

    if int(update_result.rowcount or 0) == 0:
        db.rollback()
        raise ApprovalError(
            409,
            "approval_not_pending",
            "Approval request is no longer pending (already decided, consumed, or expired).",
        )

    db.commit()
    db.refresh(approval)
    return approval, raw_token


def verify_and_consume_approval(
    *,
    db: Session,
    approval_id: uuid.UUID,
    raw_token: str,
    user: User,
    agent: Agent,
    tool_name: str,
    arguments: dict[str, Any],
) -> ApprovalRequest:
    """Strictly verify identity, status, expiry, token, and payload hash, then consume atomically."""
    approval = db.get(ApprovalRequest, approval_id)
    if approval is None:
        raise ApprovalError(404, "approval_not_found", "Approval request not found.")

    # 1. Identity binding: requester & agent must match the original paused call.
    if approval.requester_user_id != user.id or approval.agent_id != agent.id:
        raise ApprovalError(
            403,
            "approval_identity_mismatch",
            "Approval identity mismatch: user or agent does not match the original request.",
        )

    # 2. Status checks (clear audit reason for every terminal/non-approved state).
    if approval.status == "consumed":
        raise ApprovalError(
            409,
            "approval_replay_blocked",
            "approval_replay_blocked: Approval token was already used.",
        )
    if approval.status == "rejected":
        raise ApprovalError(
            409,
            "approval_rejected",
            "approval_rejected: Approval request was rejected by a reviewer.",
        )
    if approval.status == "expired":
        raise ApprovalError(
            409,
            "approval_expired",
            "approval_expired: Approval request has expired.",
        )
    if approval.status == "pending":
        raise ApprovalError(
            403,
            "approval_not_yet_approved",
            "approval_not_yet_approved: Approval request is still awaiting human review.",
        )

    # 3. Expiration check.
    now_utc = datetime.now(timezone.utc)
    expires_at = (
        approval.expires_at
        if approval.expires_at.tzinfo is not None
        else approval.expires_at.replace(tzinfo=timezone.utc)
    )
    if expires_at <= now_utc:
        db.execute(
            update(ApprovalRequest)
            .where(
                ApprovalRequest.id == approval_id,
                ApprovalRequest.status == "approved",
            )
            .values(status="expired")
        )
        db.commit()
        raise ApprovalError(
            409,
            "approval_expired",
            "approval_expired: Approval token has expired.",
        )

    # 4. Constant-time SHA-256 token verification.
    candidate_hash = hash_approval_token(raw_token.strip())
    if not hmac.compare_digest(candidate_hash, approval.token_hash or ""):
        raise ApprovalError(
            403,
            "invalid_approval_token",
            "invalid_approval_token: Provided approval token is invalid.",
        )

    # 5. Bait-and-switch tamper check: canonical payload hash must match identically.
    incoming_hash = compute_payload_hash(
        requester_user_id=user.id,
        agent_id=agent.id,
        tool_name=tool_name,
        arguments=arguments,
    )
    if not hmac.compare_digest(incoming_hash, approval.payload_hash):
        raise ApprovalError(
            403,
            "approval_payload_mismatch",
            "approval_payload_mismatch: Arguments do not match approved action.",
        )

    # 6. Atomic single-use consume (stops concurrent replay attacks).
    consume_result = db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.id == approval_id,
            ApprovalRequest.status == "approved",
            ApprovalRequest.expires_at > now_utc,
        )
        .values(status="consumed", consumed_at=now_utc)
    )
    if int(consume_result.rowcount or 0) == 0:
        db.rollback()
        raise ApprovalError(
            409,
            "approval_replay_blocked",
            "approval_replay_blocked: Approval token was already consumed or expired.",
        )

    db.commit()
    db.refresh(approval)
    return approval
