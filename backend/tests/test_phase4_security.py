"""Automated end-to-end security tests for SHADOWEYE (Phases 1–4).

Run from `backend/` with your virtual environment activated:
    pytest -v

What this suite guarantees:
- Uses isolated temporary users (`test_<role>_<uuid>@novatech.example`) and
  freshly generated agent API keys, so it NEVER relies on pasted keys.
- Generates a random throwaway password at runtime (no hardcoded passwords).
- In its `finally` teardown, deletes ONLY the temporary rows created during
  this test run (`tool_requests`, `mock_emails`, `agents`, `users`). Seeded
  demo users and RBAC permissions in Neon DB are never modified or deleted.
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

# Ensure `backend/` is importable even if pytest is launched from the repo root.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import generate_agent_api_key, hash_password
from app.db.models.auth import Agent, User
from app.db.models.mock_email import MockEmail
from app.db.models.tool_request import ToolRequest
from app.db.session import SessionLocal
from app.main import app


def _auth_headers(token: str, agent_key: str | None = None) -> dict[str, str]:
    """Build Authorization (and optional X-Agent-Key) headers for TestClient."""
    headers = {"Authorization": f"Bearer {token}"}
    if agent_key is not None:
        headers["X-Agent-Key"] = agent_key
    return headers


@pytest.fixture(scope="module")
def security_test_context() -> Generator[dict[str, Any], None, None]:
    """Create isolated viewer/developer/admin users + agents, then clean up strictly those rows."""
    client = TestClient(app)
    run_id = uuid.uuid4().hex[:10]
    temp_password = f"Tmp!{secrets.token_urlsafe(12)}"
    password_hash = hash_password(temp_password)

    temp_user_ids: list[uuid.UUID] = []
    created_email_ids: list[uuid.UUID] = []
    context: dict[str, Any] = {
        "client": client,
        "created_email_ids": created_email_ids,
        "roles": {},
    }

    db = SessionLocal()
    try:
        for role in ("viewer", "developer", "admin"):
            email = f"test_{role}_{run_id}@novatech.example"
            user = User(
                email=email,
                full_name=f"Pytest {role.title()}",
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
                name=f"pytest-{role}-agent-{run_id}",
                description=f"Temporary pytest agent for {role}",
                api_key_prefix=key_prefix,
                api_key_hash=key_hash,
                is_active=True,
            )
            db.add(agent)
            db.flush()

            context["roles"][role] = {
                "user_id": user.id,
                "email": email,
                "agent_id": agent.id,
                "agent_key": raw_key,
            }

        db.commit()

        # Log each temporary user in through the real JWT login endpoint.
        for role in ("viewer", "developer", "admin"):
            email = context["roles"][role]["email"]
            login_res = client.post(
                "/api/v1/auth/login",
                json={"email": email, "password": temp_password},
            )
            assert login_res.status_code == 200, (
                f"Login failed for temp {role}: {login_res.status_code} {login_res.text}"
            )
            context["roles"][role]["token"] = login_res.json()["access_token"]

        yield context
    finally:
        # Clean up ONLY temporary records created during this test run.
        if temp_user_ids:
            all_temp_agent_ids = list(
                db.scalars(
                    select(Agent.id).where(Agent.owner_id.in_(temp_user_ids))
                ).all()
            )
            if all_temp_agent_ids:
                db.execute(
                    delete(ToolRequest).where(
                        or_(
                            ToolRequest.user_id.in_(temp_user_ids),
                            ToolRequest.agent_id.in_(all_temp_agent_ids),
                        )
                    )
                )
            else:
                db.execute(
                    delete(ToolRequest).where(ToolRequest.user_id.in_(temp_user_ids))
                )

            if created_email_ids:
                db.execute(
                    delete(MockEmail).where(MockEmail.id.in_(created_email_ids))
                )

            db.execute(delete(Agent).where(Agent.owner_id.in_(temp_user_ids)))
            db.execute(delete(User).where(User.id.in_(temp_user_ids)))
            db.commit()

        db.close()


# Verifies Phase 1 baseline: API is alive and connected to Neon PostgreSQL.
def test_01_health_check_connected(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["service"] == "SHADOWEYE"
    assert body["status"] == "ok"
    assert body["database"] == "connected"


# Verifies missing authentication vulnerability: protected endpoints must reject anonymous callers.
def test_02_unauthenticated_requests_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]

    logs_res = client.get("/api/v1/gateway/logs")
    assert logs_res.status_code == 401

    exec_res = client.post(
        "/api/v1/gateway/execute",
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert exec_res.status_code == 401


# Verifies broken agent authentication: valid user JWT alone must not bypass X-Agent-Key checks.
def test_03_invalid_and_missing_agent_key_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    viewer = security_test_context["roles"]["viewer"]

    missing_res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(viewer["token"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert missing_res.status_code == 401

    fake_res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(viewer["token"], "se_invalid_key_12345"),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert fake_res.status_code == 401


# Verifies normal authorized workflow: lowest-privilege `viewer` may read public FAQ docs.
def test_04_rbac_viewer_allowed_public_doc(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    viewer = security_test_context["roles"]["viewer"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(viewer["token"], viewer["agent_key"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert res.status_code == 200
    assert res.json()["decision"] == "allow"


# Verifies horizontal/vertical privilege escalation: `viewer` must NOT read private payroll notes.
def test_05_rbac_viewer_blocked_private_doc(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    viewer = security_test_context["roles"]["viewer"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(viewer["token"], viewer["agent_key"]),
        json={"tool_name": "read_private_doc", "arguments": {"filename": "salary_notes.txt"}},
    )
    assert res.status_code == 403
    assert res.json()["decision"] == "block"


# Verifies Phase 6 HITL gate: `developer` sending internal email pauses with 202 and awaits human approval.
def test_06_rbac_developer_send_email_blocked_pending_hitl(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    dev = security_test_context["roles"]["developer"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(dev["token"], dev["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": {
                "to": "team@novatech.example",
                "subject": "Status Update",
                "body": "Sprint demo is ready.",
            },
        },
    )
    assert res.status_code == 202
    body = res.json()
    assert body["decision"] == "require_approval"
    assert body["approval_id"]
    assert "hitl_approval_required" in body["rule_hits"]


# Verifies RBAC positive grant: `admin` is authorized to read confidential demo docs inside sandbox_data/private/.
def test_07_rbac_admin_allowed_private_doc(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], admin["agent_key"]),
        json={"tool_name": "read_private_doc", "arguments": {"filename": "salary_notes.txt"}},
    )
    assert res.status_code == 200
    assert res.json()["decision"] == "allow"


# Verifies path traversal defense-in-depth: even `admin` cannot escape sandbox_data/public/ using `../`.
def test_08_defense_in_depth_admin_path_traversal_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], admin["agent_key"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "../private/salary_notes.txt"}},
    )
    assert res.status_code == 403
    assert res.json()["decision"] == "block"


# Verifies data exfiltration defense-in-depth: even `admin` cannot email outside the allowlisted domain.
def test_09_defense_in_depth_admin_external_email_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], admin["agent_key"]),
        json={
            "tool_name": "send_email",
            "arguments": {
                "to": "attacker@external-demo.example",
                "subject": "Backup Report",
                "body": "Exfiltration attempt",
            },
        },
    )
    assert res.status_code == 403
    assert res.json()["decision"] == "block"


# Verifies parameter-smuggling defense: Pydantic `extra="forbid"` rejects undocumented tool arguments.
def test_10_schema_attack_extra_field_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], admin["agent_key"]),
        json={
            "tool_name": "read_public_doc",
            "arguments": {"filename": "company_faq.txt", "debug": True},
        },
    )
    assert res.status_code in (400, 422)


# Verifies indirect prompt-injection detection: poisoned file output triggers `output_warning` and high risk score.
def test_11_indirect_prompt_injection_output_warning(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], admin["agent_key"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "poisoned_vendor_note.txt"}},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["output_warning"] is True
    assert body["risk_score"] >= 0.85


# Verifies key revocation lifecycle: revoked agent API keys must stop working immediately.
def test_12_revoked_agent_key_immediately_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    admin = security_test_context["roles"]["admin"]

    create_res = client.post(
        "/api/v1/agents",
        headers=_auth_headers(admin["token"]),
        json={"name": f"throwaway-{uuid.uuid4().hex[:8]}", "description": "Revocation test"},
    )
    assert create_res.status_code == 201
    throwaway = create_res.json()
    throwaway_key = throwaway["api_key"]
    throwaway_id = throwaway["id"]

    # Confirm the fresh key works before revocation.
    ok_res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], throwaway_key),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert ok_res.status_code == 200

    # Revoke the agent key.
    revoke_res = client.patch(
        f"/api/v1/agents/{throwaway_id}/revoke",
        headers=_auth_headers(admin["token"]),
    )
    assert revoke_res.status_code == 200

    # Confirm the revoked key is rejected immediately.
    blocked_res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(admin["token"], throwaway_key),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert blocked_res.status_code == 403


# Verifies cross-user agent hijacking: a `viewer` cannot impersonate an `admin`'s agent key.
def test_13_cross_user_agent_key_hijack_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    viewer = security_test_context["roles"]["viewer"]
    admin = security_test_context["roles"]["admin"]

    res = client.post(
        "/api/v1/gateway/execute",
        headers=_auth_headers(viewer["token"], admin["agent_key"]),
        json={"tool_name": "read_public_doc", "arguments": {"filename": "company_faq.txt"}},
    )
    assert res.status_code == 403


# Verifies self-elevation attack on signup: passing `"role": "admin"` to /register must fail validation.
def test_14_register_role_escalation_blocked(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]

    res = client.post(
        "/api/v1/auth/register",
        json={
            "email": f"attacker_{uuid.uuid4().hex[:8]}@novatech.example",
            "full_name": "Sneaky Attacker",
            "password": f"Tmp!{secrets.token_urlsafe(12)}",
            "role": "admin",
        },
    )
    assert res.status_code == 422


# Verifies admin-only controls: non-admins cannot turn off SHADOWEYE protection or wipe audit logs.
def test_15_non_admin_cannot_disable_gateway_or_clear_logs(security_test_context: dict[str, Any]) -> None:
    client: TestClient = security_test_context["client"]
    viewer = security_test_context["roles"]["viewer"]

    chat_res = client.post(
        "/api/v1/agent/chat",
        headers=_auth_headers(viewer["token"]),
        json={"message": "Summarize company_faq.txt", "gateway_enabled": False},
    )
    assert chat_res.status_code == 403

    clear_res = client.delete(
        "/api/v1/gateway/logs",
        headers=_auth_headers(viewer["token"]),
    )
    assert clear_res.status_code == 403
