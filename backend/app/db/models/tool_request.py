"""SQLAlchemy ORM model logging every SHADOWEYE gateway decision."""

from datetime import datetime
from typing import Any
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

# Use native PostgreSQL JSONB when connected to PostgreSQL, and standard JSON elsewhere.
JSON_PAYLOAD = JSON().with_variant(JSONB(), "postgresql")


class ToolRequest(Base):
    """Audit record for one tool call inspected by the SHADOWEYE gateway."""

    __tablename__ = "tool_requests"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    # Phase 4 identity columns — intentionally NULLABLE so existing Phase 3 rows survive migration.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    agent_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("agents.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    user_role: Mapped[str | None] = mapped_column(String(32), nullable=True)
    agent_name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        default="demo_agent",
        server_default="demo_agent",
    )
    tool_name: Mapped[str] = mapped_column(String(100), nullable=False)
    # Truncated and secret-redacted copy of tool arguments (never raw secrets).
    arguments_sanitized: Mapped[dict[str, Any]] = mapped_column(
        JSON_PAYLOAD,
        nullable=False,
    )
    # Kept as String(32) so future phases can add values like "require_approval" cleanly.
    decision: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        index=True,
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    rule_hits: Mapped[list[str]] = mapped_column(JSON_PAYLOAD, nullable=False)
    output_warning: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    # "agent_runtime" (from the agent loop) or "gateway_api" (direct /gateway/execute call).
    source: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="agent_runtime",
        server_default="agent_runtime",
    )
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )
