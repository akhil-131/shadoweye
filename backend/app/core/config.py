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
        description="SQLAlchemy 2.0 PostgreSQL 19 connection URL (postgresql+psycopg://...).",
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


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance so `.env` is only read once."""
    return Settings()


settings = get_settings()
