"""Automated test suite for Phase 7 (Analytics, Security Events & Append-Only Audit Logs).

Run from `backend/` after `alembic upgrade head`:
    pytest -v

All temporary users, agents, tool_requests, threat_detections, approval_requests,
security_events, audit_logs, and mock_emails created during this run are deleted
cleanly in `finally`. Seeded demo accounts and permissions in Neon DB are untouched.
"""

from collections.abc import Generator
from pathlib import Path
import secrets
import sys
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, or_, select

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import generate_agent_api_key, hash_password
from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import Agent, User
from app.db.models.observability import AuditLog, SecurityEvent
from app.db.models.threat_detection import ThreatDetection
from app.db.models.tool_request import ToolRequest
from app.db.session import SessionLocal
from app.main import app


def _headers(token: str, agent_key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {token}"}
    if agent_key is not None:
        h["X-Agent-Key"] = agent_key
    return h


@pytest.fixture(scope="module")
def phase7_ctx() -> Generator[dict[str, Any], None, None]:
    """Create isolated viewer, developer, and admin users + agents, then tear down."""
    run_id = uuid.uuid4().hex[:10]
    temp_password = f"Tmp!{secrets.token_urlsafe(12)}"
    password_hash = hash_password(temp_password)

    temp_user_ids: list[uuid.UUID] = []
    temp_emails: list[str] = []
    db = SessionLocal()

    with TestClient(app) as client:
        ctx: dict[str, Any] = {
            "client": client,
            "db": db,
            "run_id": run_id,
            "temp_password": temp_password,
            "users": {},
        }
        try:
            for role in ("viewer", "developer", "admin"):
                email = f"test_p7_{role}_{run_id}@novatech.example"
                temp_emails.append(email)
                user = User(
                    email=email,
                    full_name=f"Pytest P7 {role}",
                    password_hash=password_hash,
                    role=role,
                    is_active=True,
                )
                db.add(user)
                db.flush()
                temp_user_ids.append(user.id)

                raw_key, key_prefix, key_hash = generate_agent_api_key()
                agent = Agent(
                    owner_id=user.id,
                    name=f"pytest-p7-{role}-{run_id}",
                    description=f"Temporary Phase 7 agent for {role}",
                    api_key_prefix=key_prefix,
                    api_key_hash=key_hash,
                    is_active=True,
                )
                db.add(agent)
                db.flush()

                ctx["users"][role] = {
                    "id": user.id,
                    "email": email,
                    "agent_id": agent.id,
                    "agent_key": raw_key,
                }

            db.commit()

            for role in ("viewer", "developer", "admin"):
                login_res = client.post(
                    "/api/v1/auth/login",
                    json={"email": ctx["users"][role]["email"], "password": temp_password},
                )
                assert login_res.status_code == 200, login_res.text
                ctx["users"][role]["token"] = login_res.json()["access_token"]

            yield ctx
        finally:
            if temp_user_ids:
                all_agent_ids = list(
                    db.scalars(
                        select(Agent.id).where(Agent.owner_id.in_(temp_user_ids))
                    ).all()
                )
                db.execute(
                    delete(AuditLog).where(
                        or_(
                            AuditLog.actor_user_id.in_(temp_user_ids),
                            AuditLog.actor_email.in_(temp_emails),
                        )
                    )
                )
                db.execute(
                    delete(SecurityEvent).where(SecurityEvent.user_id.in_(temp_user_ids))
                )
                db.execute(
                    delete(ApprovalRequest).where(
                        ApprovalRequest.requester_user_id.in_(temp_user_ids)
                    )
                )
                db.execute(
                    delete(ThreatDetection).where(
                        ThreatDetection.user_id.in_(temp_user_ids)
                    )
                )
                if all_agent_ids:
                    db.execute(
                        delete(ToolRequest).where(
                            or_(
                                ToolRequest.user_id.in_(temp_user_ids),
                                ToolRequest.agent_id.in_(all_agent_ids),
                            )
                        )
                    )
                else:
                    db.execute(
                        delete(ToolRequest).where(ToolRequest.user_id.in_(temp_user_ids))
                    )
                db.execute(delete(Agent).where(Agent.owner_id.in_(temp_user_ids)))
                db.execute(delete(User).where(User.id.in_(temp_user_ids)))
                db.commit()
            db.close()


# 1. Analytics summary requires authentication.
def test_01_analytics_summary_requires_auth(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    res = client.get("/api/v1/analytics/summary")
    assert res.status_code == 401


# 2. Blocked path traversal creates a high-severity SecurityEvent and gateway.block AuditLog.
def test_02_blocked_attack_creates_security_event_and_audit_log(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]
    db = phase7_ctx["db"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(admin["token"], admin["agent_key"]),
        json={
            "tool_name": "read_public_doc",
            "arguments": {"filename": "../private/salary_notes.txt"},
        },
    )
    assert res.status_code == 403
    req_id = uuid.UUID(res.json()["request_id"])

    event = db.scalar(
        select(SecurityEvent).where(SecurityEvent.tool_request_id == req_id)
    )
    assert event is not None
    assert event.severity == "high"
    assert event.event_type == "path_traversal_blocked"
    assert "path traversal" in event.message.lower()

    audit = db.scalar(
        select(AuditLog).where(
            AuditLog.resource_id == str(req_id),
            AuditLog.action == "gateway.block",
        )
    )
    assert audit is not None
    assert audit.status == "denied"


# 3. Summary reflects real counts, time series, tool usage, risk buckets, and top rules.
def test_03_analytics_summary_reflects_real_counts_and_buckets(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]
    dev = phase7_ctx["users"]["developer"]

    # 1 allowed call
    r_ok = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(admin["token"], admin["agent_key"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert r_ok.status_code == 200

    # 1 HITL require_approval call
    r_hitl = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": {
                "to": "team@novatech.example",
                "subject": "P7 Summary Check",
                "body": "Testing analytics aggregation.",
            },
        },
    )
    assert r_hitl.status_code == 202

    sum_res = client.get("/api/v1/analytics/summary?days=7", headers=_headers(admin["token"]))
    assert sum_res.status_code == 200
    body = sum_res.json()
    kpis = body["kpis"]
    assert kpis["total_requests"] >= 3
    assert kpis["allowed_requests"] >= 1
    assert kpis["blocked_requests"] >= 1
    assert kpis["approval_required_requests"] >= 1
    assert len(body["requests_over_time"]) == 7
    assert len(body["tool_usage"]) >= 1
    assert len(body["risk_distribution"]) == 4
    assert len(body["top_triggered_rules"]) >= 1


# 4. Analytics & security events are strictly role-scoped.
def test_04_analytics_and_events_are_role_scoped(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]
    viewer = phase7_ctx["users"]["viewer"]

    admin_sum = client.get("/api/v1/analytics/summary", headers=_headers(admin["token"]))
    viewer_sum = client.get("/api/v1/analytics/summary", headers=_headers(viewer["token"]))
    assert admin_sum.json()["scope"] == "global"
    assert viewer_sum.json()["scope"] == "user"

    viewer_events = client.get("/api/v1/security/events", headers=_headers(viewer["token"]))
    assert viewer_events.status_code == 200
    for item in viewer_events.json()["items"]:
        assert item["user_id"] == str(viewer["id"])


# 5. Severity filter returns only matching security events.
def test_05_security_events_severity_filter_works(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]

    res = client.get(
        "/api/v1/security/events?severity=high",
        headers=_headers(admin["token"]),
    )
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 1
    assert all(item["severity"] == "high" for item in data["items"])


# 6. Audit logs endpoint is strictly admin-only.
def test_06_audit_logs_admin_only(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]
    dev = phase7_ctx["users"]["developer"]
    viewer = phase7_ctx["users"]["viewer"]

    assert client.get("/api/v1/audit-logs", headers=_headers(viewer["token"])).status_code == 403
    assert client.get("/api/v1/audit-logs", headers=_headers(dev["token"])).status_code == 403

    admin_res = client.get("/api/v1/audit-logs", headers=_headers(admin["token"]))
    assert admin_res.status_code == 200
    body = admin_res.json()
    assert "total" in body and "items" in body
    assert body["total"] >= 1


# 7. Auth login + agent create/revoke are audited without leaking passwords or raw keys.
def test_07_auth_and_agent_actions_recorded_in_audit_logs(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]
    db = phase7_ctx["db"]

    create_res = client.post(
        "/api/v1/agents",
        headers=_headers(admin["token"]),
        json={"name": f"p7-audit-agent-{phase7_ctx['run_id']}", "description": "Audit check"},
    )
    assert create_res.status_code == 201
    created = create_res.json()
    raw_key = created["api_key"]
    agent_id = created["id"]

    rev_res = client.patch(
        f"/api/v1/agents/{agent_id}/revoke",
        headers=_headers(admin["token"]),
    )
    assert rev_res.status_code == 200

    rows = list(
        db.scalars(
            select(AuditLog).where(AuditLog.actor_user_id == admin["id"])
        ).all()
    )
    actions = {r.action for r in rows}
    assert "auth.login_success" in actions
    assert "agent.created" in actions
    assert "agent.revoked" in actions

    # Ensure raw API key and temporary password never appear in metadata or summary.
    for row in rows:
        blob = f"{row.summary} {row.event_metadata}"
        assert raw_key not in blob
        assert phase7_ctx["temp_password"] not in blob


# 8. Audit logs are append-only (no DELETE endpoint exposed).
def test_08_audit_logs_are_append_only_no_delete_endpoint(phase7_ctx: dict[str, Any]) -> None:
    client: TestClient = phase7_ctx["client"]
    admin = phase7_ctx["users"]["admin"]

    res = client.delete("/api/v1/audit-logs", headers=_headers(admin["token"]))
    assert res.status_code in (404, 405)
