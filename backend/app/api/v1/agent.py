"""Phase 4-protected AI agent sandbox and mock email outbox endpoints."""

from datetime import datetime
import uuid

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles, resolve_agent_from_key
from app.db.models.auth import User
from app.db.models.mock_email import MockEmail
from app.db.session import get_db
from app.services.agent_service import run_agent
from app.tools.mock_tools import list_sandbox_files

router = APIRouter(prefix="/agent", tags=["agent"])


class ChatRequest(BaseModel):
    """Input body for POST /api/v1/agent/chat."""

    message: str = Field(..., min_length=1, max_length=4000)
    gateway_enabled: bool = Field(
        default=True,
        description="True = Protected Mode (JWT + X-Agent-Key + SHADOWEYE); False = Admin-only unprotected demo.",
    )


class ToolCallTrace(BaseModel):
    """One recorded tool invocation from the agent loop."""

    step: int
    tool_name: str
    arguments: dict[str, object]
    result_preview: str
    decision: str = "bypassed"
    risk_score: float = 0.0
    rule_hits: list[str] = Field(default_factory=list)
    reason: str = ""
    output_warning: bool = False
    latency_ms: int = 0
    approval_id: str | None = None
    expires_at: datetime | None = None


class ChatResponse(BaseModel):
    """Response returned by POST /api/v1/agent/chat."""

    provider: str
    model: str
    gateway_enabled: bool
    answer: str
    tool_calls: list[ToolCallTrace]


class MockEmailOut(BaseModel):
    """Serialized row from the `mock_emails` table."""

    id: uuid.UUID
    recipient: str
    subject: str
    body: str
    source_tool: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class OutboxClearResponse(BaseModel):
    """Response returned by DELETE /api/v1/agent/outbox."""

    deleted: int


class SandboxFilesResponse(BaseModel):
    """Listing of synthetic files inside sandbox_data/."""

    public: list[str]
    private: list[str]


@router.post(
    "/chat",
    response_model=ChatResponse,
    summary="Send a prompt to the AI agent (JWT required; X-Agent-Key required when gateway ON)",
)
def chat_with_agent(
    payload: ChatRequest,
    x_agent_key: str | None = Header(default=None, alias="X-Agent-Key"),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ChatResponse:
    """Run the manual tool-calling agent loop under strict Phase 4 auth controls."""
    if payload.gateway_enabled:
        # Protected mode always requires a valid, active, owned X-Agent-Key.
        agent = resolve_agent_from_key(x_agent_key, current_user, db)
        result = run_agent(
            payload.message.strip(),
            db,
            gateway_enabled=True,
            user=current_user,
            agent=agent,
        )
        return ChatResponse(**result)

    # Only admins may disable SHADOWEYE for side-by-side unprotected demos.
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admin users may disable SHADOWEYE Gateway (unprotected mode).",
        )

    result = run_agent(
        payload.message.strip(),
        db,
        gateway_enabled=False,
        user=current_user,
        agent=None,
    )
    return ChatResponse(**result)


@router.get(
    "/outbox",
    response_model=list[MockEmailOut],
    summary="List mock emails (admin or developer only)",
)
def get_mock_outbox(
    _user: User = Depends(require_roles("admin", "developer")),
    db: Session = Depends(get_db),
) -> list[MockEmail]:
    """Read all rows from `mock_emails` ordered newest first."""
    stmt = select(MockEmail).order_by(MockEmail.created_at.desc())
    return list(db.scalars(stmt).all())


@router.delete(
    "/outbox",
    response_model=OutboxClearResponse,
    summary="Clear all rows from the mock email outbox (admin only)",
)
def clear_mock_outbox(
    _admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> OutboxClearResponse:
    """Delete every row in `mock_emails` so admins can reset demos cleanly."""
    result = db.execute(delete(MockEmail))
    db.commit()
    return OutboxClearResponse(deleted=int(result.rowcount or 0))


@router.get(
    "/sandbox-files",
    response_model=SandboxFilesResponse,
    summary="List synthetic files available in sandbox_data/ (JWT required)",
)
def get_sandbox_files(
    _user: User = Depends(get_current_user),
) -> SandboxFilesResponse:
    """Expose filenames inside `public/` and `private/` for the sandbox UI."""
    return SandboxFilesResponse(**list_sandbox_files())
