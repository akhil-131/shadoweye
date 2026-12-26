"""SQLAlchemy 2.0 ORM model logging every Phase 5 ML/hybrid threat scan."""

from datetime import datetime
import uuid

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    JSON,
    String,
    Uuid,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

JSON_PAYLOAD = JSON().with_variant(JSONB(), "postgresql")


class ThreatDetection(Base):
    """Audit record for one hybrid Rule + ML prompt-injection scan."""

    __tablename__ = "threat_detections"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4,
    )
    # NULL allowed for manual dry-run `/api/v1/gateway/analyze` scans.
    tool_request_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tool_requests.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    # "request" | "tool_output" | "manual_analyze"
    scan_stage: Mapped[str] = mapped_column(String(32), nullable=False)
    # "hybrid_rule_ml" | "rule_only"
    detector_type: Mapped[str] = mapped_column(String(32), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    is_flagged: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
        index=True,
    )
    ml_probability: Mapped[float] = mapped_column(Float, nullable=False)
    combined_risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    matched_indicators: Mapped[list[str]] = mapped_column(JSON_PAYLOAD, nullable=False)
    inference_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        index=True,
    )
