"""Application configuration loaded from environment variables and `.env`."""

from functools import lru_cache
import json
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

# backend/app/core/config.py -> parents[3] points to the repository root (`shadoweye/`).
ROOT_DIR = Path(__file__).resolve().parents[3]
ENV_FILE = ROOT_DIR / ".env"


class Settings(BaseSettings):
    """Typed runtime settings validated by Pydantic at startup."""

    APP_NAME: str = "SHADOWEYE"
    ENVIRONMENT: str = "development"
    # Required from environment / `.env` so no database credentials live in source code.
    DATABASE_URL: str = Field(
        ...,
        description="PostgreSQL connection URL (Neon cloud or local; auto-normalized to psycopg v3).",
    )
    # Kept as a string so `.env` can hold either a comma-separated list or a JSON array.
    CORS_ORIGINS: str = "http://localhost:5173"

    # Phase 2 AI Agent settings (optional; defaults to offline mock mode).
    LLM_PROVIDER: Literal["mock", "gemini"] = "mock"
    GEMINI_API_KEY: str = ""
    # Read from `.env` instead of hardcoding a model string that may become outdated.
    GEMINI_MODEL: str = ""

    # Phase 3 Security Gateway settings: comma-separated internal email domains
    # allowed for the `send_email` tool. Any other domain is blocked by policy.
    ALLOWED_EMAIL_DOMAINS: str = "novatech.example"

    # Phase 4 Auth settings: NEVER hardcode a real secret in source code.
    # Must be at least 32 characters when signing or verifying JWT tokens.
    JWT_SECRET_KEY: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRE_MINUTES: int = 60

    # Phase 5 Lightweight ML settings (scikit-learn TF-IDF + Logistic Regression).
    # Relative paths resolve from `backend/` so both `uvicorn` and `pytest` find them.
    ML_MODEL_PATH: str = "../ml/models/injection_tfidf_v1.joblib"
    ML_METRICS_PATH: str = "../ml/models/metrics_v1.json"
    # Probability threshold above which ML flags a prompt as suspicious.
    ML_SUSPICIOUS_THRESHOLD: float = 0.60
    ML_AUTO_BLOCK_THRESHOLD: float = 0.88

    # Phase 6 Human-in-the-Loop (HITL) approval expiration window (5 minutes default).
    APPROVAL_TTL_SECONDS: int = 300

    model_config = SettingsConfigDict(
        env_file=ENV_FILE,
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @field_validator("LLM_PROVIDER", mode="before")
    @classmethod
    def normalize_llm_provider(cls, value: object) -> object:
        """Allow uppercase/whitespace in `.env` (e.g. `GEMINI` -> `gemini`)."""
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @property
    def sqlalchemy_database_url(self) -> str:
        """Normalize DATABASE_URL so SQLAlchemy always uses the `psycopg` v3 driver.

        Cloud providers like Neon often give `postgres://...` or `postgresql://...`,
        which would otherwise make SQLAlchemy look for `psycopg2` (not installed).
        """
        url = self.DATABASE_URL.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://") :]
        if url.startswith("postgresql://"):
            return "postgresql+psycopg://" + url[len("postgresql://") :]
        return url

    @property
    def cors_origins_list(self) -> list[str]:
        """Parse CORS_ORIGINS into a clean list of allowed origin strings."""
        raw = self.CORS_ORIGINS.strip()
        if not raw:
            return []

        if raw.startswith("["):
            parsed = json.loads(raw)
            return [str(origin).strip() for origin in parsed if str(origin).strip()]

        return [origin.strip() for origin in raw.split(",") if origin.strip()]

    @property
    def allowed_origins_list(self) -> list[str]:
        """Alias for CORS_ORIGINS parsed list (no wildcard allowed)."""
        return [origin for origin in self.cors_origins_list if origin != "*"]

    @property
    def allowed_email_domains_list(self) -> list[str]:
        """Parse ALLOWED_EMAIL_DOMAINS into lowercase domain strings."""
        return [
            domain.strip().lower().lstrip("@")
            for domain in self.ALLOWED_EMAIL_DOMAINS.split(",")
            if domain.strip().lstrip("@")
        ]

    @property
    def resolved_ml_model_path(self) -> Path:
        """Resolve ML_MODEL_PATH cleanly regardless of current working directory."""
        path = Path(self.ML_MODEL_PATH)
        if path.is_absolute():
            return path
        return (ROOT_DIR / "backend" / path).resolve()

    @property
    def resolved_ml_metrics_path(self) -> Path:
        """Resolve ML_METRICS_PATH cleanly regardless of current working directory."""
        path = Path(self.ML_METRICS_PATH)
        if path.is_absolute():
            return path
        return (ROOT_DIR / "backend" / path).resolve()


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance so `.env` is only read once."""
    return Settings()


settings = get_settings()
