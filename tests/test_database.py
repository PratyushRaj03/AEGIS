"""Tests for SQLite database initialization, metadata persistence, and events."""

from __future__ import annotations

from pathlib import Path

from app.database.database import DatabaseManager


def test_database_initializes_metadata_and_health(tmp_path: Path) -> None:
    """DatabaseManager should create schema, seed metadata, and pass health checks."""
    db_file = tmp_path / "data" / "aegis_test.db"
    manager = DatabaseManager(db_file)
    try:
        manager.initialize(workspace_name="Test SOC", app_version="0.1.0")
        assert manager.health_check() is True

        metadata = manager.get_metadata_map()
        assert metadata["schema_version"] == DatabaseManager.SCHEMA_VERSION
        assert metadata["active_workspace"] == "Test SOC"
        assert metadata["app_version"] == "0.1.0"
    finally:
        manager.dispose()


def test_database_records_and_fetches_system_events(tmp_path: Path) -> None:
    """System events must persist with explicit is_demo provenance tracking."""
    db_file = tmp_path / "data" / "aegis_events.db"
    manager = DatabaseManager(db_file)
    try:
        manager.initialize(workspace_name="Test SOC", app_version="0.1.0")
        manager.record_system_event(
            level="INFO",
            source="test.suite",
            title="Real Diagnostic Event",
            detail="Verified SQLite persistence.",
            is_demo=False,
        )
        events = manager.fetch_recent_events(limit=5)
        assert len(events) == 1
        assert events[0].title == "Real Diagnostic Event"
        assert events[0].is_demo is False
    finally:
        manager.dispose()
