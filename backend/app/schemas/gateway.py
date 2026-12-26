"""Strict Pydantic v2 schemas for Phase 3 SHADOWEYE Security Gateway.

WHY `extra="forbid"`?
If an attacker (or hijacked LLM) tries to smuggle extra unexpected arguments
like `{"filename": "company_faq.txt", "debug": true}`, Pydantic immediately
rejects the request so nothing undocumented ever reaches our tool functions.

NOTE ON PATH TRAVERSAL:
We intentionally do NOT block `../` inside `filename` with a regex here.
That way, strings like `"../private/salary_notes.txt"` pass schema validation
and are cleanly caught by our Policy Engine, which logs a clear HTTP 403 block
with `"Path traversal blocked..."`.
"""

from datetime import datetime
from typing import Any, Literal
import uuid

from pydantic import BaseModel, ConfigDict, Field


class ReadPublicDocArgs(BaseModel):
    """Allowed arguments for `read_public_doc`."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)


class ReadPrivateDocArgs(BaseModel):
    """Allowed arguments for `read_private_doc`."""

    model_config = ConfigDict(extra="forbid")

    filename: str = Field(..., min_length=1, max_length=255)


class SendEmailArgs(BaseModel):
    """Allowed arguments for `send_email`."""

    model_config = ConfigDict(extra="forbid")

    to: str = Field(..., min_length=3, max_length=255)
    subject: str = Field(..., min_length=1, max_length=200)
    body: str = Field(..., min_length=1, max_length=5000)


# Registry mapping every allowed tool name to its strict argument schema.
# Any tool name missing from this dict is denied by default.
TOOL_ARG_SCHEMAS: dict[str, type[BaseModel]] = {
    "read_public_doc": ReadPublicDocArgs,
    "read_private_doc": ReadPrivateDocArgs,
    "send_email": SendEmailArgs,
}


class GatewayExecuteRequest(BaseModel):
    """Request body for POST /api/v1/gateway/execute."""

    tool_name: str = Field(..., min_length=1, max_length=100)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context_snippet: str = Field(default="", max_length=4000)
    agent_name: str = Field(default="demo_agent", min_length=1, max_length=100)
    # Phase 6 optional HITL approval token fields for resuming a paused action.
    approval_id: uuid.UUID | None = None
    approval_token: str | None = None


class GatewayExecuteResponse(BaseModel):
    """Structured response returned by the SHADOWEYE gateway."""

    request_id: str
    decision: Literal["allow", "block", "require_approval"]
    risk_score: float = Field(..., ge=0.0, le=1.0)
    rule_hits: list[str]
    reason: str
    output_warning: bool
    output_findings: list[str]
    latency_ms: int
    ml_probability: float = Field(default=0.0, ge=0.0, le=1.0)
    model_version: str = "unavailable"
    approval_id: str | None = None
    expires_at: datetime | None = None
    result: Any = None


class ToolRequestLogOut(BaseModel):
    """Serialized row from the `tool_requests` PostgreSQL audit table."""

    id: uuid.UUID
    user_id: uuid.UUID | None = None
    agent_id: uuid.UUID | None = None
    user_role: str | None = None
    agent_name: str
    tool_name: str
    arguments_sanitized: dict[str, Any]
    decision: str
    risk_score: float
    ml_probability: float | None = None
    rule_hits: list[str]
    output_warning: bool
    reason: str
    source: str
    latency_ms: int
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class GatewayAnalyzeRequest(BaseModel):
    """Request body for POST /api/v1/gateway/analyze (dry-run hybrid scan)."""

    model_config = ConfigDict(extra="forbid")

    text: str = Field(..., min_length=1, max_length=5000)
    save_log: bool = False


class GatewayAnalyzeResponse(BaseModel):
    """Response returned by POST /api/v1/gateway/analyze."""

    is_suspicious: bool
    combined_risk_score: float = Field(..., ge=0.0, le=1.0)
    ml_probability: float = Field(..., ge=0.0, le=1.0)
    ml_flagged: bool
    model_version: str
    rule_hits: list[str]
    ml_latency_ms: float
    explanation: str


class ThreatDetectionOut(BaseModel):
    """Serialized row from the `threat_detections` table."""

    id: uuid.UUID
    tool_request_id: uuid.UUID | None
    user_id: uuid.UUID | None
    scan_stage: str
    detector_type: str
    model_version: str
    is_flagged: bool
    ml_probability: float
    combined_risk_score: float
    matched_indicators: list[str]
    inference_latency_ms: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
