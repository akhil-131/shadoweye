"""Automated security tests for Phase 6 (HITL Approvals, Replay & Tamper Protection).

Run from `backend/` after `alembic upgrade head`:
    pytest -v

All temporary users, agents, tool_requests, threat_detections, approval_requests,
and mock_emails created during this test run are deleted cleanly in `finally`.
Seeded demo accounts and permissions in Neon DB are never modified.
"""

from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
import secrets
import sys
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import delete, or_, select, update

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import generate_agent_api_key, hash_password
from app.db.models.approval_request import ApprovalRequest
from app.db.models.auth import Agent, User
from app.db.models.mock_email import MockEmail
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
def hitl_ctx() -> Generator[dict[str, Any], None, None]:
    """Create isolated dev, other-dev, and admin users + agents, then tear down cleanly."""
    run_id = uuid.uuid4().hex[:10]
    temp_password = f"Tmp!{secrets.token_urlsafe(12)}"
    password_hash = hash_password(temp_password)

    temp_user_ids: list[uuid.UUID] = []
    created_email_ids: list[uuid.UUID] = []
    db = SessionLocal()

    with TestClient(app) as client:
        ctx: dict[str, Any] = {
            "client": client,
            "db": db,
            "created_email_ids": created_email_ids,
            "run_id": run_id,
            "users": {},
        }
        try:
            specs = [
                ("dev", "developer"),
                ("other_dev", "developer"),
                ("admin", "admin"),
            ]
            for key, role in specs:
                user = User(
                    email=f"test_hitl_{key}_{run_id}@novatech.example",
                    full_name=f"Pytest HITL {key}",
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
                    name=f"pytest-hitl-{key}-{run_id}",
                    description=f"Temporary HITL agent for {key}",
                    api_key_prefix=key_prefix,
                    api_key_hash=key_hash,
                    is_active=True,
                )
                db.add(agent)
                db.flush()

                ctx["users"][key] = {
                    "id": user.id,
                    "email": user.email,
                    "agent_id": agent.id,
                    "agent_key": raw_key,
                }

            db.commit()

            for key in ("dev", "other_dev", "admin"):
                login_res = client.post(
                    "/api/v1/auth/login",
                    json={"email": ctx["users"][key]["email"], "password": temp_password},
                )
                assert login_res.status_code == 200, login_res.text
                ctx["users"][key]["token"] = login_res.json()["access_token"]

            yield ctx
        finally:
            if temp_user_ids:
                all_agent_ids = list(
                    db.scalars(
                        select(Agent.id).where(Agent.owner_id.in_(temp_user_ids))
                    ).all()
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
                        delete(ToolRequest).where(
                            ToolRequest.user_id.in_(temp_user_ids)
                        )
                    )
                if created_email_ids:
                    db.execute(
                        delete(MockEmail).where(MockEmail.id.in_(created_email_ids))
                    )
                db.execute(delete(Agent).where(Agent.owner_id.in_(temp_user_ids)))
                db.execute(delete(User).where(User.id.in_(temp_user_ids)))
                db.commit()
            db.close()


def _create_pending_email_approval(ctx: dict[str, Any], subject: str) -> tuple[str, dict[str, str]]:
    """Helper to pause a developer internal email and return `(approval_id, arguments)`."""
    client: TestClient = ctx["client"]
    dev = ctx["users"]["dev"]
    args = {
        "to": "team@novatech.example",
        "subject": subject,
        "body": "Hello team, status update from Phase 6 HITL test.",
    }
    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={"tool_name": "send_email", "arguments": args},
    )
    assert res.status_code == 202, res.text
    body = res.json()
    assert body["decision"] == "require_approval"
    assert body["approval_id"]
    return body["approval_id"], args


# Verifies developer internal email pauses in HITL queue (202) and does NOT send immediately.
def test_01_developer_internal_email_returns_202_pending_approval(hitl_ctx: dict[str, Any]) -> None:
    db = hitl_ctx["db"]
    subj = f"HITL Test 01 {hitl_ctx['run_id']}"
    approval_id, _ = _create_pending_email_approval(hitl_ctx, subj)

    approval = db.get(ApprovalRequest, uuid.UUID(approval_id))
    assert approval is not None
    assert approval.status == "pending"

    sent = db.scalar(select(MockEmail).where(MockEmail.subject == subj))
    assert sent is None


# Verifies defense-in-depth BEFORE HITL: external email is blocked 403 immediately (no approval row).
def test_02_external_email_still_blocked_before_hitl(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    db = hitl_ctx["db"]

    before_count = len(
        list(
            db.scalars(
                select(ApprovalRequest).where(
                    ApprovalRequest.requester_user_id == dev["id"]
                )
            ).all()
        )
    )
    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": {
                "to": "attacker@external-demo.example",
                "subject": "Exfil",
                "body": "Should never enter HITL queue",
            },
        },
    )
    assert res.status_code == 403
    assert res.json()["decision"] == "block"

    after_count = len(
        list(
            db.scalars(
                select(ApprovalRequest).where(
                    ApprovalRequest.requester_user_id == dev["id"]
                )
            ).all()
        )
    )
    assert after_count == before_count


# Verifies callers cannot bypass review by supplying a still-pending approval_id.
def test_03_bypass_with_pending_approval_id_blocked(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    approval_id, args = _create_pending_email_approval(hitl_ctx, f"HITL Test 03 {hitl_ctx['run_id']}")

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": args,
            "approval_id": approval_id,
            "approval_token": "apv_not_approved_yet",
        },
    )
    assert res.status_code == 403
    assert res.json()["decision"] == "block"


# Verifies authorization: a different non-admin developer cannot approve someone else's request.
def test_04_unauthorized_other_user_cannot_approve(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    other_dev = hitl_ctx["users"]["other_dev"]
    approval_id, _ = _create_pending_email_approval(hitl_ctx, f"HITL Test 04 {hitl_ctx['run_id']}")

    res = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(other_dev["token"]),
        json={"decision": "approve", "execute_now": False},
    )
    assert res.status_code == 403


# Verifies bait-and-switch tamper protection: changing recipient after approval is blocked (403).
def test_05_bait_and_switch_payload_tampering_blocked(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    admin = hitl_ctx["users"]["admin"]
    subj = f"HITL Test 05 {hitl_ctx['run_id']}"
    approval_id, args = _create_pending_email_approval(hitl_ctx, subj)

    decide_res = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={"decision": "approve", "execute_now": False},
    )
    assert decide_res.status_code == 200, decide_res.text
    raw_token = decide_res.json()["approval_token"]
    assert raw_token

    # Tamper recipient from team@novatech.example -> ceo@novatech.example!
    tampered_args = {**args, "to": "ceo@novatech.example"}
    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": tampered_args,
            "approval_id": approval_id,
            "approval_token": raw_token,
        },
    )
    assert res.status_code == 403
    assert "approval_payload_mismatch" in res.json()["rule_hits"]


# Verifies valid token + exact payload executes once (200), saves 1 mock email, and marks consumed.
def test_06_valid_token_executes_once_and_consumes(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    admin = hitl_ctx["users"]["admin"]
    db = hitl_ctx["db"]
    subj = f"HITL Test 06 {hitl_ctx['run_id']}"
    approval_id, args = _create_pending_email_approval(hitl_ctx, subj)

    decide_res = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={"decision": "approve", "execute_now": False},
    )
    assert decide_res.status_code == 200
    raw_token = decide_res.json()["approval_token"]

    exec_res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": args,
            "approval_id": approval_id,
            "approval_token": raw_token,
        },
    )
    assert exec_res.status_code == 200, exec_res.text
    body = exec_res.json()
    assert body["decision"] == "allow"
    email_id = uuid.UUID(body["result"]["email_id"])
    hitl_ctx["created_email_ids"].append(email_id)

    approval = db.get(ApprovalRequest, uuid.UUID(approval_id))
    assert approval is not None and approval.status == "consumed"

    # Store token/args for replay test_07.
    hitl_ctx["consumed_approval"] = (approval_id, raw_token, args, subj)


# Verifies replay attack protection: re-submitting a consumed token returns 409 Conflict.
def test_07_replay_attack_with_consumed_token_returns_409(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    db = hitl_ctx["db"]
    approval_id, raw_token, args, subj = hitl_ctx["consumed_approval"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": args,
            "approval_id": approval_id,
            "approval_token": raw_token,
        },
    )
    assert res.status_code == 409
    assert "approval_replay_blocked" in res.json()["rule_hits"]

    emails = list(db.scalars(select(MockEmail).where(MockEmail.subject == subj)).all())
    assert len(emails) == 1


# Verifies rejection workflow: rejected approvals cannot be re-approved or executed later.
def test_08_reject_workflow_blocks_execution_and_redirection(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    dev = hitl_ctx["users"]["dev"]
    admin = hitl_ctx["users"]["admin"]
    approval_id, args = _create_pending_email_approval(hitl_ctx, f"HITL Test 08 {hitl_ctx['run_id']}")

    rej = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={"decision": "reject", "comment": "Not authorized"},
    )
    assert rej.status_code == 200
    assert rej.json()["approval"]["status"] == "rejected"

    re_approve = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={"decision": "approve", "execute_now": False},
    )
    assert re_approve.status_code == 409

    exec_res = client.post(
        "/api/v1/gateway/execute",
        headers=_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": args,
            "approval_id": approval_id,
            "approval_token": "apv_fake_after_reject",
        },
    )
    assert exec_res.status_code in (403, 409)


# Verifies expiration enforcement: overdue pending approval cannot be approved and turns `expired`.
def test_09_expired_approval_cannot_be_approved_or_executed(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    admin = hitl_ctx["users"]["admin"]
    db = hitl_ctx["db"]
    approval_id, _ = _create_pending_email_approval(hitl_ctx, f"HITL Test 09 {hitl_ctx['run_id']}")

    past = datetime.now(timezone.utc) - timedelta(minutes=10)
    db.execute(
        update(ApprovalRequest)
        .where(ApprovalRequest.id == uuid.UUID(approval_id))
        .values(expires_at=past)
    )
    db.commit()

    decide_res = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={"decision": "approve", "execute_now": False},
    )
    assert decide_res.status_code == 409

    db.expire_all()
    approval = db.get(ApprovalRequest, uuid.UUID(approval_id))
    assert approval is not None and approval.status == "expired"


# Verifies one-click Approve & Execute atomically approves, consumes, and sends 1 mock email.
def test_10_one_click_approve_and_execute_now(hitl_ctx: dict[str, Any]) -> None:
    client: TestClient = hitl_ctx["client"]
    admin = hitl_ctx["users"]["admin"]
    db = hitl_ctx["db"]
    subj = f"HITL Test 10 {hitl_ctx['run_id']}"
    approval_id, _ = _create_pending_email_approval(hitl_ctx, subj)

    res = client.post(
        f"/api/v1/approvals/{approval_id}/decide",
        headers=_headers(admin["token"]),
        json={
            "decision": "approve",
            "comment": "Looks safe — send now",
            "execute_now": True,
        },
    )
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["approval"]["status"] == "consumed"
    assert body["approval_token"] is None
    assert body["execution"]["decision"] == "allow"

    email_id = uuid.UUID(body["execution"]["result"]["email_id"])
    hitl_ctx["created_email_ids"].append(email_id)

    saved = db.get(MockEmail, email_id)
    assert saved is not None and saved.subject == subj
