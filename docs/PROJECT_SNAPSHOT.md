# SHADOWEYE — Project Pause Snapshot

- **Project:** SHADOWEYE (AI Agent Security Gateway, Runtime Protection & Threat Detection Platform)
- **Status:** Paused after Phase 4 implementation (to learn core fundamentals first)
- **Paused Date:** 2026-12-21
- **Local Path:** `C:\Projects\shadoweye`
- **Target Hardware:** Windows 11 laptop, 8 GB RAM (no dedicated GPU required)

## 1. Completed Code (Phases 1–4)

- **Phase 1 — Foundation:** FastAPI backend, Pydantic Settings config, SQLAlchemy 2.0 + `psycopg` v3 session setup, Alembic migration setup, `GET /api/v1/health` (`SELECT 1`), React + TypeScript + Vite + Tailwind CSS status UI.
- **Phase 2 — Unprotected AI Agent & Mock Tools:** Synthetic sandbox files (`sandbox_data/public/`, `sandbox_data/private/`), `mock_emails` table, manual tool-calling loop (`mock` and `gemini` modes), Mock Email Outbox UI.
- **Phase 3 — Security Gateway:** Strict Pydantic v2 validation (`extra="forbid"`), regex rule-based scanner (`scanner.py`), deterministic default-deny policy engine (`policy_engine.py`), path canonicalization + symlink guard, email domain allowlist, tool output indirect-injection warnings, `tool_requests` logging table, Protected vs. Unprotected toggle, Direct Gateway Attack Tester.
- **Phase 4 — Auth, Agent API Keys & RBAC:** Argon2 password hashing (`argon2-cffi`), JWT access tokens (`PyJWT`), SHA-256 hashed agent keys (`X-Agent-Key`), `users`, `agents`, `tools`, and `permissions` tables, defense-in-depth RBAC checks, `backend/scripts/seed_phase4.py`, Login/Register UI, Agents panel, RBAC Matrix panel.

## 2. Database Schema Present in Codebase

1. `alembic_version` — Migration history
2. `mock_emails` — Simulated outgoing email log
3. `tool_requests` — Intercepted gateway decisions, risk scores, rules, latency, nullable `user_id`/`agent_id`/`user_role`
4. `users` — Accounts with roles (`admin`, `developer`, `viewer`)
5. `agents` — Registered AI agents and SHA-256 `api_key_hash` / `api_key_prefix`
6. `tools` — Tool registry with risk tiers and default effects
7. `permissions` — Role/agent-to-tool RBAC rules

Demo emails created by `seed_phase4.py`: `admin@novatech.example`, `dev@novatech.example`, `viewer@novatech.example`.

## 3. Environment Variable Names (Values Stored Locally in `.env`)

- Core: `APP_NAME`, `ENVIRONMENT`, `CORS_ORIGINS`, `VITE_API_BASE_URL`
- Database: `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_PORT`, `DATABASE_URL`
- LLM: `LLM_PROVIDER`, `GEMINI_API_KEY`, `GEMINI_MODEL`
- Security: `ALLOWED_EMAIL_DOMAINS`, `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `JWT_EXPIRE_MINUTES`

## 4. Known Open Issues at Time of Pause

1. **PostgreSQL 19.0 service broken (`postgresql-x64-19`):**
   - `pg_ctl.exe` and `postgres.exe` were missing from `C:\Program Files\PostgreSQL\19\bin` (Windows Event ID 7000 / Error 2).
   - Service startup type set to `Manual` so Windows stays quiet on reboot.
   - Data backup saved at `C:\Users\Akhil\Desktop\pg19_data_backup\data` (contains `base`, `global`, `pg_wal`, `postgresql.conf`, `pg_hba.conf`, `PG_VERSION`).
   - When returning: either restore missing files from the official EDB binaries ZIP / repair install, OR switch local dev to a clean fresh PostgreSQL install (or Docker PostgreSQL).
2. **Phase 4 Test 2 (`Invalid agent API key.`):**
   - Unresolved because PostgreSQL went down mid-debug.
   - When returning: verify full ~46-char `se_...` key (not the UI prefix) is trimmed and sent in the `X-Agent-Key` header by `frontend/src/api/client.ts` and matches `hash_api_key` in `backend/app/api/deps.py`.

## 5. Remaining Phases (If Resuming Later)

- **Phase 5:** ML Prompt-Injection Classifier (TF-IDF + Logistic Regression baseline, Precision/Recall/F1, latency benchmark)
- **Phase 6:** Human-in-the-Loop (HITL) Approval Queue (single-use tokens, payload SHA-256 binding, expiry, atomic transitions)
- **Phase 7:** Monitoring & Analytics Dashboard (Recharts, filters, alert explanations)
- **Phase 8:** Automated Security Testing (`pytest` attack suite for OWASP LLM risks) & optional Docker code sandbox
- **Phase 9:** Deployment, CI (`GitHub Actions`), final README, screenshots & demo video

## 6. Clean Restart Checklist (When Ready)

1. Ensure PostgreSQL is running (repair PG 19 or use a fresh local/Docker Postgres DB named `shadoweye`).
2. Verify `.env` has working `DATABASE_URL` (`postgresql+psycopg://...`) and a fresh `JWT_SECRET_KEY`.
3. Recreate `backend/.venv` if deleted, install `requirements.txt`, run `alembic upgrade head`, and run `python -m scripts.seed_phase4`.
4. Recreate `frontend/node_modules` if deleted (`npm install`) and run `npm run dev`.
5. Run Phase 4 Tests 1–5 before touching Phase 5.