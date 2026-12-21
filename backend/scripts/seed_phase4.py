"""Idempotent seed script for Phase 4 (tools, default RBAC matrix, demo users & agents).

Run from `backend/` after `alembic upgrade head`:
    python scripts/seed_phase4.py

Password handling:
- Reads `DEMO_SEED_PASSWORD` from your environment / `.env` if set.
- Otherwise prompts interactively with `getpass.getpass()` (no hardcoded passwords!).
- Only needed when creating demo users that do not already exist.
"""

from getpass import getpass
import os
from pathlib import Path
import sys

from sqlalchemy import select

# Ensure `backend/` is importable even when executed as `python scripts/seed_phase4.py`.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import generate_agent_api_key, hash_password
from app.db.models.auth import Agent, Permission, Tool, User
from app.db.session import SessionLocal

SEED_TOOLS = [
    {
        "name": "read_public_doc",
        "description": "Read a public document from sandbox_data/public/.",
        "risk_tier": "low",
        "default_effect": "deny",
    },
    {
        "name": "read_private_doc",
        "description": "Read a confidential document from sandbox_data/private/.",
        "risk_tier": "medium",
        "default_effect": "deny",
    },
    {
        "name": "send_email",
        "description": "Save a simulated email into the mock_emails outbox.",
        "risk_tier": "high",
        "default_effect": "deny",
    },
]

# Default global RBAC matrix (`agent_id = NULL`).
SEED_PERMISSIONS = {
    "viewer": {
        "read_public_doc": "allow",
        "read_private_doc": "deny",
        "send_email": "deny",
    },
    "developer": {
        "read_public_doc": "allow",
        "read_private_doc": "deny",
        "send_email": "require_approval",  # Blocked until Phase 6 HITL queue
    },
    "admin": {
        "read_public_doc": "allow",
        "read_private_doc": "allow",
        "send_email": "allow",
    },
}

DEMO_USERS = [
    ("admin@novatech.example", "NovaTech Admin", "admin", "admin-demo-agent"),
    ("dev@novatech.example", "NovaTech Developer", "developer", "dev-demo-agent"),
    ("viewer@novatech.example", "NovaTech Viewer", "viewer", "viewer-demo-agent"),
]


def _resolve_seed_password() -> str:
    """Get seed password from env or secure interactive prompt (never hardcoded)."""
    env_pw = os.environ.get("DEMO_SEED_PASSWORD", "").strip()
    if env_pw:
        if len(env_pw) < 8:
            raise SystemExit("DEMO_SEED_PASSWORD must be at least 8 characters long.")
        return env_pw

    # Also check root `.env` if the shell didn't export it directly.
    env_path = BACKEND_DIR.parent / ".env"
    if env_path.exists():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith("DEMO_SEED_PASSWORD="):
                val = stripped.split("=", 1)[1].strip().strip('"').strip("'")
                if val:
                    if len(val) < 8:
                        raise SystemExit("DEMO_SEED_PASSWORD in .env must be at least 8 characters.")
                    return val

    prompted = getpass("Enter password for new demo users (min 8 chars): ").strip()
    if len(prompted) < 8:
        raise SystemExit("Password must be at least 8 characters long.")
    return prompted


def seed() -> None:
    """Insert missing Phase 4 seed records without duplicating existing rows."""
    db = SessionLocal()
    newly_created_keys: list[tuple[str, str, str]] = []

    try:
        # 1. Seed Tool catalog
        tools_by_name: dict[str, Tool] = {}
        for item in SEED_TOOLS:
            tool = db.scalar(select(Tool).where(Tool.name == item["name"]))
            if tool is None:
                tool = Tool(**item, is_enabled=True)
                db.add(tool)
                db.flush()
                print(f"[+] Created tool: {tool.name} ({tool.risk_tier})")
            else:
                print(f"[=] Tool exists:  {tool.name}")
            tools_by_name[tool.name] = tool

        # 2. Seed global RBAC permissions (`agent_id IS NULL`)
        for role, tool_effects in SEED_PERMISSIONS.items():
            for tool_name, effect in tool_effects.items():
                tool = tools_by_name[tool_name]
                perm = db.scalar(
                    select(Permission).where(
                        Permission.role == role,
                        Permission.agent_id.is_(None),
                        Permission.tool_id == tool.id,
                    )
                )
                if perm is None:
                    perm = Permission(
                        role=role,
                        agent_id=None,
                        tool_id=tool.id,
                        effect=effect,
                    )
                    db.add(perm)
                    print(f"[+] Created perm: {role:9s} | {tool_name:16s} -> {effect}")
                else:
                    print(f"[=] Perm exists:  {role:9s} | {tool_name:16s} -> {perm.effect}")

        # 3. Check if any demo users need to be created before asking for a password
        missing_users = [
            entry
            for entry in DEMO_USERS
            if db.scalar(select(User).where(User.email == entry[0])) is None
        ]
        seed_password_hash = hash_password(_resolve_seed_password()) if missing_users else ""

        # 4. Seed demo users + one demo agent per user
        for email, full_name, role, agent_name in DEMO_USERS:
            user = db.scalar(select(User).where(User.email == email))
            if user is None:
                user = User(
                    email=email,
                    full_name=full_name,
                    password_hash=seed_password_hash,
                    role=role,
                    is_active=True,
                )
                db.add(user)
                db.flush()
                print(f"[+] Created user: {email} ({role})")
            else:
                print(f"[=] User exists:  {email} ({user.role})")

            existing_agent = db.scalar(
                select(Agent).where(Agent.owner_id == user.id)
            )
            if existing_agent is None:
                raw_key, key_prefix, key_hash = generate_agent_api_key()
                agent = Agent(
                    owner_id=user.id,
                    name=agent_name,
                    description=f"Seeded demo agent for {email}",
                    api_key_prefix=key_prefix,
                    api_key_hash=key_hash,
                    is_active=True,
                )
                db.add(agent)
                db.flush()
                newly_created_keys.append((email, agent_name, raw_key))
                print(f"[+] Created agent: {agent_name} (prefix: {key_prefix}...)")
            else:
                print(
                    f"[=] Agent exists for {email}: {existing_agent.name} "
                    f"(prefix: {existing_agent.api_key_prefix}...)"
                )

        db.commit()

        if newly_created_keys:
            print("\n" + "=" * 72)
            print("SAVE THESE DEMO AGENT API KEYS NOW — THEY ARE SHOWN ONLY ONCE!")
            print("=" * 72)
            for email, agent_name, raw_key in newly_created_keys:
                print(f"  {email:26s} | {agent_name:18s} | {raw_key}")
            print("=" * 72 + "\n")
        else:
            print("\nSeed complete — no new agent keys were generated.")
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


if __name__ == "__main__":
    seed()
