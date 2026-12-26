"""Expose all ORM models so Alembic autogenerate registers them on Base.metadata."""

from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import Agent, Permission, Tool, User
from app.db.models.mock_email import MockEmail
from app.db.models.observability import AuditLog, SecurityEvent
from app.db.models.threat_detection import ThreatDetection
from app.db.models.tool_request import ToolRequest

__all__ = [
    "Agent",
    "ApprovalRequest",
    "AuditLog",
    "MockEmail",
    "Permission",
    "SecurityEvent",
    "ThreatDetection",
    "Tool",
    "ToolRequest",
    "User",
]
