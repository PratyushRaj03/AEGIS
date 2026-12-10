# Changelog

All notable changes to **AEGIS** are documented in this file.

## [0.1.0] - 2026-12-10 — Phase 1: Project Foundation & Desktop Shell

### Added
- Initialized Git repository on `main` and created public GitHub repository `PratyushRaj03/AEGIS`.
- Added `.gitignore`, `.env.example`, `pyproject.toml`, and pinned `requirements.txt`.
- Implemented core path resolution (`app/core/paths.py`), domain exceptions (`app/core/exceptions.py`), and application lifecycle bootstrap (`app/core/application.py`).
- Implemented Pydantic settings validation (`app/config/settings.py`) with `safe_summary()` redaction.
- Implemented rotating file logging (`app/config/logging_config.py`) with `SensitiveDataFilter` redacting credentials, API keys, and tokens.
- Implemented SQLite persistence via SQLAlchemy 2.0 (`app/database/database.py`, `app/database/models/metadata.py`) storing `app_metadata` and `system_events` with explicit `is_demo` provenance.
- Implemented `SystemStatusService` (`app/services/system_status.py`) decoupling diagnostics and the 10-module navigation registry from Qt widgets.
- Implemented dark workstation QSS theme (`app/ui/themes/dark_theme.py`) and inline high-DPI SVG icon renderer (`app/ui/resources/icons.py`).
- Implemented reusable desktop components: `SidebarNav`, `TopHeader`, `MetricCard`, `SectionPanel`, `StatusBadge`, and `EmptyStateWidget`.
- Implemented `MainWindow` shell and 10 navigable views: `CommandCenterPage`, `SystemLogsPage`, `SettingsPage`, `AboutDialog`, and `ModulePlaceholderPage` for planned intelligence modules.
- Added automated Pytest suite (`tests/test_config.py`, `tests/test_database.py`, `tests/test_application.py`) with 10 passing tests and clean Ruff checks.
- Created project documentation suite (`README.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/DECISIONS.md`, `docs/DEVELOPMENT_GUIDE.md`, `docs/PROJECT_LOG.md`, `docs/PHASE_LOG.md`).
