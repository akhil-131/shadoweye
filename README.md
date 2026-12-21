# SHADOWEYE

**AI Agent Security Gateway, Runtime Protection & Threat Detection Platform**

> **Current status:** Phase 1 (Foundation) — FastAPI backend, PostgreSQL 16 database, SQLAlchemy 2.0 + Alembic wiring, and a minimal React + TypeScript + Vite + Tailwind CSS health status dashboard.

## Project Structure

```text
shadoweye/
├── backend/
│   ├── alembic/              # Database migrations (SQLAlchemy 2.0)
│   ├── alembic.ini
│   ├── app/
│   │   ├── api/v1/health.py  # GET /api/v1/health
│   │   ├── core/config.py    # Pydantic Settings (.env loader)
│   │   ├── db/base.py        # SQLAlchemy 2.0 DeclarativeBase
│   │   ├── db/session.py     # Engine, SessionLocal, get_db dependency
│   │   └── main.py           # FastAPI app + CORS middleware
│   └── requirements.txt
├── frontend/                 # React + TypeScript + Vite + Tailwind CSS
├── ml/
│   ├── data/                 # Placeholder for future datasets
│   └── models/               # Placeholder for future trained models
├── sandbox_data/public/      # Placeholder for future sandbox assets
├── docs/                     # Placeholder for project documentation
├── docker-compose.yml        # PostgreSQL 16 with volume & healthcheck
├── .env.example              # Safe local placeholder environment variables
└── .gitignore
```

## Quickstart (Phase 1)

### 1. Create your local `.env`

```powershell
Copy-Item .env.example .env
```

Edit `.env` and replace `replace_with_local_password` in both `POSTGRES_PASSWORD` and `DATABASE_URL` with your own local password.

### 2. Start PostgreSQL 16

```powershell
docker compose up -d
docker compose ps
```

Wait until `shadoweye-postgres` reports `healthy`.

### 3. Start the Backend (FastAPI)

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

Verify the health endpoint:

- Health check: `http://localhost:8000/api/v1/health`
- Interactive docs: `http://localhost:8000/docs`

Optional — verify Alembic reads your config cleanly:

```powershell
alembic current
```

### 4. Start the Frontend (React + Vite)

In a new terminal:

```powershell
cd frontend
Copy-Item .env.example .env
npm install
npm run dev
```

Open `http://localhost:5173`. You should see **SHADOWEYE — Runtime Security Gateway** with live backend and database status badges.

## Scope Notes (Phase 1)

Auth, RBAC, ML models, AI agents, and dashboard charts are intentionally deferred to later phases to keep Phase 1 minimal and easy to run on an 8 GB RAM laptop.
