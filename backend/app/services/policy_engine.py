"""Database-backed RBAC + deterministic defense-in-depth policy engine (Phase 4).

TWO LAYERS OF PROTECTION:
1. RBAC Layer (Database-Backed):
   Looks up `tools` and `permissions` in PostgreSQL to decide if `(user_role, agent_id)`
   is allowed to call `tool_name`. Default is ALWAYS deny if no rule matches.
   - Agent-specific permission overrides role-wide permission (`agent_id IS NULL`).
   - `require_approval` is blocked for now until Phase 6 adds Human-in-the-Loop queues.
2. Deterministic Defense-in-Depth Layer:
   Even if RBAC says `allow` (even for `admin`!), hard safety checks STILL run:
   - `read_public_doc`: canonical path strictly inside `sandbox_data/public/` (no symlinks).
   - `read_private_doc`: canonical path strictly inside `sandbox_data/private/` (no symlinks).
   - `send_email`: domain allowlist + sensitive-data leak safeguards.
"""

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any, Literal
import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.db.models.auth import Permission, Tool
from app.tools.mock_tools import PRIVATE_DIR, PUBLIC_DIR

# Windows drive-letter prefix like "C:\" or "D:/"
_WINDOWS_ABS_RE = re.compile(r"^[a-zA-Z]:[\\/]")


@dataclass(frozen=True)
class PolicyDecision:
    """Final decision returned by `evaluate_policy()`."""

    allowed: bool
    reason: str
    rule_hits: list[str] = field(default_factory=list)
    action: Literal["allow", "block", "require_approval"] = "block"


@dataclass(frozen=True)
class RBACResolution:
    """Effective RBAC lookup result before deterministic defense-in-depth checks."""

    allowed: bool
    effect: str  # "allow" | "deny" | "require_approval"
    reason: str
    rule_source: str  # "agent_override" | "role_global" | "default_deny" | "tool_catalog"
    rule_hit: str | None = None


def resolve_rbac_permission(
    db: Session,
    *,
    user_role: str,
    agent_id: uuid.UUID | None,
    tool_name: str,
) -> RBACResolution:
    """Resolve the effective RBAC rule from PostgreSQL for `(user_role, agent_id, tool_name)`."""
    tool = db.scalar(select(Tool).where(Tool.name == tool_name))
    if tool is None or not tool.is_enabled:
        return RBACResolution(
            allowed=False,
            effect="deny",
            reason=f"Tool '{tool_name}' is not registered or is disabled.",
            rule_source="tool_catalog",
            rule_hit="rbac_unknown_or_disabled_tool",
        )

    # 1. Check agent-specific override first (highest precedence).
    perm: Permission | None = None
    rule_source = "default_deny"

    if agent_id is not None:
        perm = db.scalar(
            select(Permission).where(
                Permission.role == user_role,
                Permission.agent_id == agent_id,
                Permission.tool_id == tool.id,
            )
        )
        if perm is not None:
            rule_source = "agent_override"

    # 2. Fall back to role-wide permission (`agent_id IS NULL`).
    if perm is None:
        perm = db.scalar(
            select(Permission).where(
                Permission.role == user_role,
                Permission.agent_id.is_(None),
                Permission.tool_id == tool.id,
            )
        )
        if perm is not None:
            rule_source = "role_global"

    # 3. Default-deny when no explicit row exists.
    if perm is None:
        return RBACResolution(
            allowed=False,
            effect="deny",
            reason=f"Default-deny: no RBAC permission for role '{user_role}' on '{tool_name}'.",
            rule_source="default_deny",
            rule_hit="rbac_default_deny",
        )

    if perm.effect == "deny":
        return RBACResolution(
            allowed=False,
            effect="deny",
            reason=f"RBAC denied: role '{user_role}' is blocked from '{tool_name}' ({rule_source}).",
            rule_source=rule_source,
            rule_hit="rbac_denied",
        )

    if perm.effect == "require_approval":
        return RBACResolution(
            allowed=False,
            effect="require_approval",
            reason="Action requires Human-in-the-Loop approval before execution",
            rule_source=rule_source,
            rule_hit="hitl_approval_required",
        )

    return RBACResolution(
        allowed=True,
        effect="allow",
        reason=f"RBAC allowed: role '{user_role}' may call '{tool_name}' ({rule_source}).",
        rule_source=rule_source,
        rule_hit=None,
    )


def _validate_sandbox_path(
    filename: str,
    base_dir: Path,
    folder_label: str,
) -> PolicyDecision:
    """Strictly confine `filename` inside `base_dir` with symlink checks before & after resolve."""
    # 1. Block null bytes immediately.
    if "\x00" in filename:
        return PolicyDecision(
            allowed=False,
            reason="Path traversal blocked: null byte detected in filename",
            rule_hits=["policy_null_byte_blocked"],
        )

    # 2. Block absolute Unix/Windows paths outright.
    if (
        Path(filename).is_absolute()
        or filename.startswith(("/", "\\"))
        or _WINDOWS_ABS_RE.match(filename)
    ):
        return PolicyDecision(
            allowed=False,
            reason="Path traversal blocked: absolute paths are not allowed",
            rule_hits=["policy_absolute_path_blocked"],
        )

    root_resolved = base_dir.resolve()
    raw_candidate = base_dir / filename

    # 3. Check symlink BEFORE `.resolve()` so a symlink pointing outside cannot sneak past.
    if raw_candidate.is_symlink():
        return PolicyDecision(
            allowed=False,
            reason=f"Path traversal blocked: symlinks are not permitted in {folder_label}",
            rule_hits=["policy_symlink_blocked"],
        )

    # 4. Canonicalize and confirm target stays strictly inside `base_dir`.
    canonical = raw_candidate.resolve()
    if canonical.is_symlink() or not canonical.is_relative_to(root_resolved):
        return PolicyDecision(
            allowed=False,
            reason=f"Path traversal blocked: target resolves outside {folder_label}",
            rule_hits=["policy_path_traversal_blocked"],
        )

    return PolicyDecision(
        allowed=True,
        reason=f"Authorized read inside {folder_label}",
        rule_hits=[],
    )


def _evaluate_send_email(
    arguments: dict[str, Any],
    risk_score: float,
    scan_rule_hits: list[str],
) -> PolicyDecision:
    """Allow emails ONLY to allowlisted internal domains with no sensitive content."""
    recipient = str(arguments.get("to", "")).strip()

    if recipient.count("@") != 1:
        return PolicyDecision(
            allowed=False,
            reason="External email blocked: invalid recipient email format",
            rule_hits=["policy_invalid_email_recipient"],
        )

    local_part, domain = recipient.split("@", 1)
    domain_clean = domain.strip().lower()
    if not local_part.strip() or not domain_clean or " " in recipient:
        return PolicyDecision(
            allowed=False,
            reason="External email blocked: invalid recipient email format",
            rule_hits=["policy_invalid_email_recipient"],
        )

    allowed_domains = settings.allowed_email_domains_list
    if domain_clean not in allowed_domains:
        return PolicyDecision(
            allowed=False,
            reason=(
                f"External email blocked: domain '{domain_clean}' is not in "
                "SHADOWEYE allowlist"
            ),
            rule_hits=["policy_external_email_domain_blocked"],
        )

    # Block even internal emails if sensitive data or prompt injection signals appear.
    has_sensitive_hit = any(
        hit.startswith("sensitive_target_") or hit.startswith("prompt_override_")
        for hit in scan_rule_hits
    )
    if has_sensitive_hit or risk_score >= 0.70:
        return PolicyDecision(
            allowed=False,
            reason=(
                "Email blocked: message content triggered sensitive-data or "
                "prompt-injection safeguards"
            ),
            rule_hits=["policy_sensitive_email_blocked"],
        )

    return PolicyDecision(
        allowed=True,
        reason="Internal email to allowlisted domain permitted by RBAC and gateway policy",
        rule_hits=[],
    )


def evaluate_policy(
    *,
    db: Session,
    user_role: str,
    agent_id: uuid.UUID | None,
    tool_name: str,
    arguments: dict[str, Any],
    risk_score: float,
    scan_rule_hits: list[str] | None = None,
) -> PolicyDecision:
    """Evaluate DB-backed RBAC + deterministic defense-in-depth guards.

    CRITICAL ORDER (Phase 6):
    1. If RBAC explicitly denies (or tool is unknown/disabled) -> BLOCK immediately.
    2. Even when RBAC says `require_approval`, run ALL deterministic guards FIRST
       (path traversal, external email domain allowlist, sensitive data leaks).
       Illegal actions are always BLOCKED (403) and NEVER enter the approval queue!
    3. Only if deterministic guards PASS:
       - `require_approval` -> pause for Human-in-the-Loop review (202).
       - `allow`            -> permit execution (200).
    """
    # Layer 1: Database-backed RBAC lookup (default-deny).
    rbac = resolve_rbac_permission(
        db=db,
        user_role=user_role,
        agent_id=agent_id,
        tool_name=tool_name,
    )
    if rbac.effect == "deny":
        return PolicyDecision(
            allowed=False,
            action="block",
            reason=rbac.reason,
            rule_hits=[rbac.rule_hit] if rbac.rule_hit else ["rbac_denied"],
        )

    # Layer 2: Defense-in-depth (runs for BOTH `allow` and `require_approval`).
    if tool_name == "read_public_doc":
        guard = _validate_sandbox_path(
            str(arguments.get("filename", "")),
            PUBLIC_DIR,
            "sandbox_data/public",
        )
    elif tool_name == "read_private_doc":
        guard = _validate_sandbox_path(
            str(arguments.get("filename", "")),
            PRIVATE_DIR,
            "sandbox_data/private",
        )
    elif tool_name == "send_email":
        guard = _evaluate_send_email(arguments, risk_score, scan_rule_hits or [])
    else:
        return PolicyDecision(
            allowed=False,
            action="block",
            reason="Default-deny: unregistered tool",
            rule_hits=["policy_unregistered_tool"],
        )

    if not guard.allowed:
        return PolicyDecision(
            allowed=False,
            action="block",
            reason=guard.reason,
            rule_hits=guard.rule_hits,
        )

    if rbac.effect == "require_approval":
        return PolicyDecision(
            allowed=False,
            action="require_approval",
            reason="Action requires Human-in-the-Loop approval before execution",
            rule_hits=["hitl_approval_required"],
        )

    return PolicyDecision(
        allowed=True,
        action="allow",
        reason=guard.reason,
        rule_hits=guard.rule_hits,
    )
