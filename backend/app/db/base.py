"""SQLAlchemy 2.0 declarative base shared by all ORM models."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for future SQLAlchemy 2.0 database models.

    Alembic inspects `Base.metadata` to autogenerate schema migrations.
    """
