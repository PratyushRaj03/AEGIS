"""SQLAlchemy declarative base for AEGIS persistence models."""

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Shared declarative base class for all AEGIS SQLite models."""
