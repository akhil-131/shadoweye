"""Rotate API keys for demo agents (default: admin & viewer) or a specific `--agent`.

Run from `C:\\Projects\\shadoweye\\backend`:
    python scripts\\rotate_demo_keys.py
    python scripts\\rotate_demo_keys.py --agent dev-hitl-agent

Safety notes:
- With `--agent <name>`, rotates ONLY that matching agent.
- Without `--agent`, rotates ONLY `admin-demo-agent` and `viewer-demo-agent`.
- Prints each raw `se_...` key ONCE on a single unwrapped line for easy copying.
"""

import argparse
from pathlib import Path
import sys

from sqlalchemy import select

# Ensure `backend/` is importable when executed as `python scripts\rotate_demo_keys.py`.
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.security import generate_agent_api_key
from app.db.models.auth import Agent, User
from app.db.session import SessionLocal

DEFAULT_TARGETS = [
    ("admin@novatech.example", "admin-demo-agent"),
    ("viewer@novatech.example", "viewer-demo-agent"),
]


def _rotate_single(db, agent: Agent, owner_email: str) -> tuple[str, str, str]:
    """Generate a new key, update the Agent row in-place, and return print tuple."""
    raw_key, key_prefix, key_hash = generate_agent_api_key()
    agent.api_key_prefix = key_prefix
    agent.api_key_hash = key_hash
    agent.is_active = True
    return (agent.name, owner_email, raw_key)


def rotate_keys(agent_name_filter: str | None = None) -> None:
    """Rotate either a single named agent or the two default demo agents."""
    db = SessionLocal()
    rotated: list[tuple[str, str, str]] = []

    try:
        if agent_name_filter is not None:
            target_name = agent_name_filter.strip()
            row = db.execute(
                select(Agent, User.email)
                .join(User, Agent.owner_id == User.id)
                .where(Agent.name == target_name)
            ).first()

            if row is None:
                available = list(
                    db.scalars(select(Agent.name).order_by(Agent.name.asc())).all()
                )
                print(f"[!] Agent '{target_name}' was not found in the database.")
                if available:
                    print("Available agents:")
                    for name in available:
                        print(f"  - {name}")
                else:
                    print("No agents exist in the database.")
                raise SystemExit(1)

            agent, email = row
            rotated.append(_rotate_single(db, agent, email))
        else:
            for owner_email, agent_name in DEFAULT_TARGETS:
                row = db.execute(
                    select(Agent, User.email)
                    .join(User, Agent.owner_id == User.id)
                    .where(User.email == owner_email, Agent.name == agent_name)
                ).first()

                if row is None:
                    print(f"[!] Not found: {agent_name} ({owner_email}) — skipped.")
                    continue

                agent, email = row
                rotated.append(_rotate_single(db, agent, email))

        if rotated:
            db.commit()
            print("Rotated keys (copy now — shown once):")
            for agent_name, email, raw_key in rotated:
                print(f"{agent_name} | {email} | {raw_key}")
        else:
            print("No matching agents were updated.")
    except SystemExit:
        raise
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rotate SHADOWEYE agent API keys in Neon DB."
    )
    parser.add_argument(
        "--agent",
        dest="agent_name",
        default=None,
        help="Rotate ONLY the agent with this exact name (e.g. dev-hitl-agent).",
    )
    args = parser.parse_args()
    rotate_keys(agent_name_filter=args.agent_name)


if __name__ == "__main__":
    main()
