"""Strict Pydantic v2 schemas for Phase 4 Authentication, Agents, and RBAC."""

from datetime import datetime
from typing import Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["admin", "developer", "viewer"]
EffectType = Literal["allow", "deny", "require_approval"]


# ---------------------------------------------------------------------------
# Auth & User Schemas
# ---------------------------------------------------------------------------
class RegisterRequest(BaseModel):
    """Public registration body. `extra="forbid"` rejects any smuggled `role` field."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=255)
    full_name: str = Field(..., min_length=1, max_length=100)
    password: str = Field(..., min_length=8, max_length=128)


class LoginRequest(BaseModel):
    """Login credentials payload."""

    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class UserOut(BaseModel):
    """Public user profile (never exposes `password_hash`)."""

    id: uuid.UUID
    email: str
    full_name: str
    role: RoleType
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LoginResponse(BaseModel):
    """JWT login response."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserOut


# ---------------------------------------------------------------------------
# Agent Schemas
# ---------------------------------------------------------------------------
class AgentCreateRequest(BaseModel):
    """Request body to register a new AI agent identity."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=100)
    description: str = Field(default="", max_length=500)


class AgentOut(BaseModel):
    """Safe agent metadata (never returns `api_key_hash` or full raw key)."""

    id: uuid.UUID
    owner_id: uuid.UUID
    name: str
    description: str
    api_key_prefix: str
    is_active: bool
    last_used_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AgentCreatedResponse(AgentOut):
    """Returned ONCE when registering a new agent — includes plain `api_key`."""

    api_key: str
    warning: str = "Save this API key now — it is shown only once and cannot be recovered."


# ---------------------------------------------------------------------------
# Tool & RBAC Permission Schemas
# ---------------------------------------------------------------------------
class ToolOut(BaseModel):
    """Tool catalog item returned by GET /api/v1/tools."""

    id: uuid.UUID
    name: str
    description: str
    risk_tier: str
    default_effect: str
    is_enabled: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PermissionUpsertRequest(BaseModel):
    """Admin payload to create or update a role (or role + agent) tool permission."""

    model_config = ConfigDict(extra="forbid")

    role: RoleType
    tool_id: uuid.UUID
    effect: EffectType
    agent_id: uuid.UUID | None = None


class PermissionOut(BaseModel):
    """Permission rule joined with tool metadata."""

    id: uuid.UUID
    role: RoleType
    agent_id: uuid.UUID | None
    tool_id: uuid.UUID
    tool_name: str
    tool_risk_tier: str
    effect: EffectType
    created_at: datetime


class PermissionCheckRequest(BaseModel):
    """Dry-run RBAC check payload."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str = Field(..., min_length=1, max_length=80)
    agent_id: uuid.UUID | None = None


class PermissionCheckResponse(BaseModel):
    """Dry-run RBAC check outcome for the current user's role."""

    allowed: bool
    effect: str
    reason: str
    rule_source: str
