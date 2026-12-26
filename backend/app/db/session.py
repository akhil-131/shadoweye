"""SQLAlchemy 2.0 engine, session factory, and FastAPI database dependency."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings

# Normalized URL guarantees `postgresql+psycopg://...` (psycopg v3 driver).
db_url = settings.sqlalchemy_database_url

# Enforce SSL when connecting to Neon Cloud if `sslmode=` is not already in the URL.
connect_args: dict[str, str] = {}
if "neon.tech" in db_url.lower() and "sslmode=" not in db_url.lower():
    connect_args["sslmode"] = "require"

# Neon serverless PostgreSQL pauses idle computes, so:
# - `pool_pre_ping=True` tests the connection before use (handles wake-up cleanly).
# - `pool_recycle=300` refreshes connections every 5 minutes before they go stale.
# - `pool_size=5` / `max_overflow=5` keeps memory low on 8 GB RAM laptops.
engine = create_engine(
    db_url,
    pool_pre_ping=True,
    pool_recycle=300,
    pool_size=5,
    max_overflow=5,
    connect_args=connect_args,
)

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
)


def get_db() -> Generator[Session, None, None]:
    """Provide a database session per request and always close it cleanly."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
