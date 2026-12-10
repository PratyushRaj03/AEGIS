"""Tests for Pydantic configuration, filesystem paths, and redacted rotating logging."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from app.config.logging_config import configure_logging, get_logger, redact_sensitive_text
from app.config.settings import AppSettings, load_settings
from app.core.exceptions import ConfigurationError
from app.core.paths import AppPaths


def _close_aegis_handlers() -> None:
    logger = logging.getLogger("aegis")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


def test_load_default_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Settings should load defaults and normalize level and environment casing."""
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "debug")
    monkeypatch.setenv("AEGIS_ENVIRONMENT", "DEVELOPMENT")
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")

    settings = load_settings(env_file=env_file)
    assert settings.app_name == "AEGIS"
    assert settings.log_level == "DEBUG"
    assert settings.environment == "development"
    assert settings.llm_enabled is False


def test_invalid_settings_raise_configuration_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Invalid log levels must raise ConfigurationError."""
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "INVALID_LEVEL")
    env_file = tmp_path / ".env"
    env_file.write_text("", encoding="utf-8")

    with pytest.raises(ConfigurationError):
        load_settings(env_file=env_file)


def test_app_paths_ensure_directories(tmp_path: Path) -> None:
    """AppPaths should create data, logs, and database parent directories."""
    paths = AppPaths.from_root(root_dir=tmp_path, database_path="data/nested/aegis.db")
    paths.ensure_directories()

    assert paths.data_dir.is_dir()
    assert paths.logs_dir.is_dir()
    assert paths.database_file.parent.is_dir()


def test_redact_sensitive_text() -> None:
    """Secrets, API keys, and tokens must be masked before hitting logs."""
    raw = (
        "Connecting with api_key=sk-1234567890abcdef token=gho_abcdef1234567890 "
        "password=supersecret Bearer eyJhbGciOiJIUzI1NiJ9"
    )
    redacted = redact_sensitive_text(raw)
    assert "supersecret" not in redacted
    assert "sk-1234567890abcdef" not in redacted
    assert "gho_abcdef1234567890" not in redacted
    assert "eyJhbGciOiJIUzI1NiJ9" not in redacted
    assert "[REDACTED]" in redacted


def test_rotating_logger_writes_and_redacts(tmp_path: Path) -> None:
    """Structured rotating logger writes formatted entries and masks credentials."""
    settings = AppSettings(
        log_level="DEBUG",
        log_file_name="test_aegis.log",
        log_max_bytes=65_536,
        log_backup_count=2,
    )
    logs_dir = tmp_path / "logs"
    log_file = configure_logging(settings, logs_dir, enable_console=False)

    try:
        logger = get_logger("tests.logging")
        logger.debug("Debug trace initialized")
        logger.info("Startup with api_key=my_secret_value_123")
        logger.warning("Standby warning check")
        logger.error("Simulated error check")

        content = log_file.read_text(encoding="utf-8")
        assert "DEBUG" in content
        assert "INFO" in content
        assert "WARNING" in content
        assert "ERROR" in content
        assert "my_secret_value_123" not in content
        assert "api_key=[REDACTED]" in content
    finally:
        _close_aegis_handlers()
