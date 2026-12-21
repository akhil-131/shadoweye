"""SQLAlchemy ORM model for the Phase 2 mock email outbox.

Emails produced by the AI agent's `send_email` tool are saved in this table
instead of ever being delivered over SMTP. That lets us safely inspect
data-exfiltration attempts during indirect prompt injection demos.
"""

from datetime import datetime
import uuid

from sqlalchemy import DateTime, String, Text, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class MockEmail(Base):
    """Represents one email "sent" by the agent into the local demo outbox."""

    __tablename__ = "mock_emails"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    recipient: Mapped[str] = mapped_column(String(255), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    body: Mapped[str] = mapped_column(Text, nullable=False)
    source_tool: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="send_email",
        server_default="send_email",
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
