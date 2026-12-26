"""Phase 4 agent registry and API key management endpoints."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.security import generate_agent_api_key
from app.db.models.auth import Agent, User
from app.db.session import get_db
from app.schemas.auth import AgentCreatedResponse, AgentCreateRequest, AgentOut
from app.services.observability_service import record_audit_log

router = APIRouter(prefix="/agents", tags=["agents"])


@router.post(
    "",
    response_model=AgentCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new AI agent and generate its one-time API key",
)
def register_agent(
    payload: AgentCreateRequest,
    current_user: User = Depends(require_roles("developer", "admin")),
    db: Session = Depends(get_db),
) -> AgentCreatedResponse:
    """Create an agent owned by the current user; raw `se_...` key is returned ONCE."""
    raw_key, key_prefix, key_hash = generate_agent_api_key()
    agent = Agent(
        owner_id=current_user.id,
        name=payload.name.strip(),
        description=payload.description.strip(),
        api_key_prefix=key_prefix,
        api_key_hash=key_hash,
        is_active=True,
    )
    db.add(agent)
    db.commit()
    db.refresh(agent)
    # Never log the raw `se_...` API key — only the safe prefix!
    record_audit_log(
        db,
        action="agent.created",
        resource_type="agent",
        resource_id=str(agent.id),
        status="success",
        summary=f"Created agent '{agent.name}' (prefix {agent.api_key_prefix}...)",
        actor_user=current_user,
        actor_agent_id=agent.id,
        metadata={"agent_name": agent.name, "api_key_prefix": agent.api_key_prefix},
    )

    return AgentCreatedResponse(
        id=agent.id,
        owner_id=agent.owner_id,
        name=agent.name,
        description=agent.description,
        api_key_prefix=agent.api_key_prefix,
        is_active=agent.is_active,
        last_used_at=agent.last_used_at,
        created_at=agent.created_at,
        api_key=raw_key,
    )


@router.get(
    "",
    response_model=list[AgentOut],
    summary="List registered agents (admins see all; others see only their own)",
)
def list_agents(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Agent]:
    """Return safe agent metadata (never returns `api_key_hash` or raw keys)."""
    stmt = select(Agent).order_by(Agent.created_at.desc())
    if current_user.role != "admin":
        stmt = stmt.where(Agent.owner_id == current_user.id)
    return list(db.scalars(stmt).all())


@router.patch(
    "/{agent_id}/revoke",
    response_model=AgentOut,
    summary="Revoke an agent API key (owner or admin only)",
)
def revoke_agent(
    agent_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Agent:
    """Mark an agent inactive so its `X-Agent-Key` stops working immediately."""
    agent = db.get(Agent, agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Agent not found.",
        )

    if agent.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to revoke this agent.",
        )

    agent.is_active = False
    db.commit()
    db.refresh(agent)
    record_audit_log(
        db,
        action="agent.revoked",
        resource_type="agent",
        resource_id=str(agent.id),
        status="success",
        summary=f"Revoked agent '{agent.name}'",
        actor_user=current_user,
        actor_agent_id=agent.id,
        metadata={"agent_name": agent.name},
    )
    return agent
