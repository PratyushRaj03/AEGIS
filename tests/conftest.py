"""Shared pytest fixtures for AEGIS unit and desktop UI tests."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from app.core.application import ApplicationContext, bootstrap_application, shutdown_application
from app.main import create_qt_application


def _close_aegis_log_handlers() -> None:
    logger = logging.getLogger("aegis")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()


@pytest.fixture(scope="session")
def qapp():
    """Provide a session-wide QApplication styled with the AEGIS dark theme."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    app = create_qt_application(["aegis-test"])
    yield app


@pytest.fixture()
def isolated_context(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[ApplicationContext]:
    """Bootstrap an isolated ApplicationContext backed by temporary storage."""
    monkeypatch.setenv("AEGIS_ENVIRONMENT", "test")
    monkeypatch.setenv("AEGIS_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("AEGIS_DATABASE_PATH", "data/test_aegis.db")

    context = bootstrap_application(root_dir=tmp_path, enable_console_logging=False)
    try:
        yield context
    finally:
        shutdown_application(context)
        _close_aegis_log_handlers()
