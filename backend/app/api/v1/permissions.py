"""Phase 4 endpoints for viewing and managing DB-backed RBAC tools and permissions."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.db.models.auth import Agent, Permission, Tool, User
from app.db.session import get_db
from app.schemas.auth import (
    PermissionCheckRequest,
    PermissionCheckResponse,
    PermissionOut,
    PermissionUpsertRequest,
    ToolOut,
)
from app.services.observability_service import record_audit_log
from app.services.policy_engine import resolve_rbac_permission

router = APIRouter(tags=["rbac"])


@router.get(
    "/tools",
    response_model=list[ToolOut],
    summary="List all registered gateway tools and their risk tiers",
)
def list_tools(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Tool]:
    """Return all rows from the `tools` catalog table."""
    return list(db.scalars(select(Tool).order_by(Tool.name.asc())).all())


@router.get(
    "/permissions",
    response_model=list[PermissionOut],
    summary="List DB-backed RBAC permission rules joined with tool metadata",
)
def list_permissions(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PermissionOut]:
    """Return all permission rules ordered by role and tool name."""
    stmt = (
        select(Permission, Tool)
        .join(Tool, Permission.tool_id == Tool.id)
        .order_by(Permission.role.asc(), Tool.name.asc(), Permission.agent_id.asc())
    )
    rows = db.execute(stmt).all()
    return [
        PermissionOut(
            id=perm.id,
            role=perm.role,
            agent_id=perm.agent_id,
            tool_id=perm.tool_id,
            tool_name=tool.name,
            tool_risk_tier=tool.risk_tier,
            effect=perm.effect,
            created_at=perm.created_at,
        )
        for perm, tool in rows
    ]


@router.post(
    "/permissions",
    response_model=PermissionOut,
    status_code=status.HTTP_200_OK,
    summary="Create or update an RBAC permission rule (admin only)",
)
def upsert_permission(
    payload: PermissionUpsertRequest,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> PermissionOut:
    """Insert a new role/agent/tool rule or update `effect` if it already exists."""
    tool = db.get(Tool, payload.tool_id)
    if tool is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Tool not found.",
        )

    if payload.agent_id is not None:
        agent = db.get(Agent, payload.agent_id)
        if agent is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Agent not found.",
            )
        existing = db.scalar(
            select(Permission).where(
                Permission.role == payload.role,
                Permission.agent_id == payload.agent_id,
                Permission.tool_id == payload.tool_id,
            )
        )
    else:
        existing = db.scalar(
            select(Permission).where(
                Permission.role == payload.role,
                Permission.agent_id.is_(None),
                Permission.tool_id == payload.tool_id,
            )
        )

    if existing is not None:
        existing.effect = payload.effect
        perm = existing
    else:
        perm = Permission(
            role=payload.role,
            agent_id=payload.agent_id,
            tool_id=payload.tool_id,
            effect=payload.effect,
        )
        db.add(perm)

    db.commit()
    db.refresh(perm)
    record_audit_log(
        db,
        action="permission.updated",
        resource_type="permission",
        resource_id=str(perm.id),
        status="success",
        summary=f"Set RBAC rule: role={perm.role}, tool={tool.name} -> {perm.effect}",
        actor_user=_admin,
        metadata={"role": perm.role, "tool_name": tool.name, "effect": perm.effect},
    )

    return PermissionOut(
        id=perm.id,
        role=perm.role,
        agent_id=perm.agent_id,
        tool_id=perm.tool_id,
        tool_name=tool.name,
        tool_risk_tier=tool.risk_tier,
        effect=perm.effect,
        created_at=perm.created_at,
    )


@router.delete(
    "/permissions/{permission_id}",
    status_code=status.HTTP_200_OK,
    summary="Delete an RBAC permission rule (admin only; reverts to default-deny)",
)
def delete_permission(
    permission_id: uuid.UUID,
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Delete a rule from `permissions`."""
    perm = db.get(Permission, permission_id)
    if perm is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Permission rule not found.",
        )

    deleted_meta = {"role": perm.role, "effect": perm.effect, "tool_id": str(perm.tool_id)}
    db.delete(perm)
    db.commit()
    record_audit_log(
        db,
        action="permission.deleted",
        resource_type="permission",
        resource_id=str(permission_id),
        status="success",
        summary=f"Deleted RBAC rule for role={deleted_meta['role']} (reverts to default-deny)",
        actor_user=_admin,
        metadata=deleted_meta,
    )
    return {"status": "deleted", "id": str(permission_id)}


@router.post(
    "/permissions/check",
    response_model=PermissionCheckResponse,
    summary="Dry-run RBAC check for the current user's role",
)
def check_permission(
    payload: PermissionCheckRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PermissionCheckResponse:
    """Preview whether the current user's role may invoke a tool (without executing it)."""
    result = resolve_rbac_permission(
        db=db,
        user_role=current_user.role,
        agent_id=payload.agent_id,
        tool_name=payload.tool_name,
    )
    return PermissionCheckResponse(
        allowed=result.allowed,
        effect=result.effect,
        reason=result.reason,
        rule_source=result.rule_source,
    )
