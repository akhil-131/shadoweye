"""FastAPI authentication and authorization dependencies for Phase 4."""

from collections.abc import Callable
from datetime import datetime, timezone
import uuid

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_access_token, hash_api_key, verify_api_key_hash
from app.db.models.auth import Agent, User
from app.db.session import get_db

# `auto_error=False` lets us return consistent, clear 401 messages for missing headers.
_bearer_scheme = HTTPBearer(auto_error=False)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Validate the `Authorization: Bearer <jwt>` header and load the active User."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer access token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(payload["sub"]))
    except RuntimeError as exc:
        # Clear configuration error if JWT_SECRET_KEY is missing/too short in `.env`.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc
    except (InvalidTokenError, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


def require_roles(*allowed_roles: str) -> Callable[[User], User]:
    """Dependency factory that restricts a route to specific RBAC roles."""

    def _checker(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied: role '{current_user.role}' does not have "
                    f"permission (requires: {', '.join(allowed_roles)})."
                ),
            )
        return current_user

    return _checker


def resolve_agent_from_key(
    raw_key: str | None,
    current_user: User,
    db: Session,
) -> Agent:
    """Validate `X-Agent-Key`, active status, and ownership; update `last_used_at`."""
    if not raw_key or not raw_key.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-Agent-Key header.",
        )

    cleaned_key = raw_key.strip()
    key_hash = hash_api_key(cleaned_key)
    agent = db.scalar(select(Agent).where(Agent.api_key_hash == key_hash))

    if agent is None or not verify_api_key_hash(cleaned_key, agent.api_key_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid agent API key.",
        )

    if not agent.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Agent '{agent.name}' has been revoked.",
        )

    # Only the agent's owner (or an admin) can invoke tools under this agent identity.
    if agent.owner_id != current_user.id and current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not own this agent API key.",
        )

    agent.last_used_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(agent)
    return agent


def get_current_agent(
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Agent:
    """FastAPI dependency validating both JWT user and `X-Agent-Key` agent."""
    return resolve_agent_from_key(x_agent_key, current_user, db)
