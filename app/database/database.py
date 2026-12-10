"""SQLite database engine, session management, and initialization for AEGIS."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config.logging_config import get_logger
from app.core.exceptions import DatabaseError
from app.database.models.base import Base
from app.database.models.metadata import AppMetadata, SystemEventRecord

logger = get_logger("database")


class DatabaseManager:
    """Manages local SQLite lifecycle, schema creation, and metadata persistence."""

    SCHEMA_VERSION = "1.0.0-phase1"

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path.resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._engine: Engine = create_engine(
            f"sqlite:///{self.database_path.as_posix()}",
            echo=False,
            future=True,
            connect_args={"check_same_thread": False},
        )
        self._configure_sqlite_pragmas()
        self._session_factory = sessionmaker(
            bind=self._engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

    def _configure_sqlite_pragmas(self) -> None:
        @event.listens_for(self._engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    @property
    def engine(self) -> Engine:
        """Expose the underlying SQLAlchemy engine."""
        return self._engine

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session scope."""
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            raise DatabaseError(f"Database transaction failed: {exc}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def initialize(self, workspace_name: str, app_version: str) -> None:
        """Create tables if missing and ensure baseline metadata records exist."""
        try:
            Base.metadata.create_all(self._engine)
            with self.session_scope() as session:
                self._upsert_metadata(session, "schema_version", self.SCHEMA_VERSION, "system")
                self._upsert_metadata(session, "app_version", app_version, "system")
                self._upsert_metadata(session, "active_workspace", workspace_name, "workspace")
                self._upsert_metadata(session, "active_phase", "Phase 1 — Foundation", "lifecycle")
                self._upsert_metadata(
                    session,
                    "last_initialized_utc",
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    "system",
                )
            logger.info("SQLite database initialized at %s", self.database_path)
        except SQLAlchemyError as exc:
            logger.exception("Failed to initialize SQLite database")
            raise DatabaseError(f"Failed to initialize SQLite database: {exc}") from exc

    def _upsert_metadata(self, session: Session, key: str, value: str, category: str) -> None:
        existing = session.scalar(select(AppMetadata).where(AppMetadata.key == key))
        if existing is None:
            session.add(AppMetadata(key=key, value=value, category=category))
        else:
            existing.value = value
            existing.category = category

    def get_metadata_map(self) -> dict[str, str]:
        """Return all stored application metadata keys and values."""
        with self.session_scope() as session:
            rows = session.scalars(select(AppMetadata).order_by(AppMetadata.key)).all()
            return {row.key: row.value for row in rows}

    def record_system_event(
        self,
        *,
        level: str,
        source: str,
        title: str,
        detail: str,
        is_demo: bool = False,
    ) -> None:
        """Persist a structured local application lifecycle event."""
        with self.session_scope() as session:
            session.add(
                SystemEventRecord(
                    level=level.upper(),
                    source=source,
                    title=title,
                    detail=detail,
                    is_demo=is_demo,
                )
            )

    def fetch_recent_events(self, limit: int = 12) -> list[SystemEventRecord]:
        """Fetch most recent recorded application events."""
        with self.session_scope() as session:
            stmt = select(SystemEventRecord).order_by(SystemEventRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def health_check(self) -> bool:
        """Verify local SQLite connectivity."""
        try:
            with self._engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except SQLAlchemyError as exc:
            logger.error("SQLite health check failed: %s", exc)
            return False

    def dispose(self) -> None:
        """Release all pooled database connections."""
        self._engine.dispose()
