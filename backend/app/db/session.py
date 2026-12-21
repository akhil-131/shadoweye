"""SQLAlchemy 2.0 engine, session factory, and FastAPI database dependency."""

from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings

# Small connection pool keeps memory usage low on 8 GB RAM laptops.
# `pool_pre_ping=True` detects stale connections after DB restarts.
# `connect_timeout=3` ensures health checks fail fast instead of hanging.
engine = create_engine(
    settings.DATABASE_URL,
    pool_pre_ping=True,
    pool_size=5,
    max_overflow=5,
    connect_args={"connect_timeout": 3},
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
