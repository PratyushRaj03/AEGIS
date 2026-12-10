# AEGIS Architectural & Technology Decisions

This document records major technical choices made during AEGIS development and the rationale behind them.

---

## ADR-001: Native PySide6 Desktop UI over Web / Electron Frameworks
- **Decision:** Build AEGIS strictly as a native desktop application using Python and PySide6 (`6.12.1`) with the Qt Fusion style and a custom dark QSS theme.
- **Reasoning:** AEGIS is a local-first cybersecurity workstation, not a SaaS dashboard. PySide6 provides direct native OS integration, low memory overhead compared to Chromium/Electron, clean threading/signal-slot primitives for future packet/ML workers, and zero web-server exposure on the user's workstation by default.

## ADR-002: Inline SVG Vector Iconography via `QtSvg`
- **Decision:** Generate monochrome and dual-tone icons programmatically from inline SVG strings via `QSvgRenderer` (`app/ui/resources/icons.py`) with 2x high-DPI scaling.
- **Reasoning:** Avoids committing binary icon packs or relying on inconsistent OS icon themes across Windows/Linux, while guaranteeing sharp rendering at any DPI scaling factor and dynamic color tinting for active vs inactive sidebar states.

## ADR-003: Pydantic Settings + Secret Redaction in Rotating Logs
- **Decision:** Use `pydantic-settings` (`AppSettings`) with `AEGIS_` env prefix, paired with `SensitiveDataFilter` in `app/config/logging_config.py`.
- **Reasoning:** Guarantees type-checked startup configuration, clean `.env` overrides, and defense-in-depth against accidentally writing API keys, GitHub tokens, or passwords into `logs/aegis.log`.

## ADR-004: SQLite with WAL Mode & SQLAlchemy 2.0 ORM
- **Decision:** Use local SQLite (`data/aegis.db`) managed by SQLAlchemy 2.0 with `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON`.
- **Reasoning:** SQLite requires zero external database services, supports concurrent reads while background workers write (essential for Phase 2+ telemetry and Phase 5 agent traces), and SQLAlchemy 2.0 provides typed ORM models and clean future migration paths.

## ADR-005: Explicit `is_demo` Provenance Tracking
- **Decision:** Tag every `SubsystemIndicator` and `SystemEventRecord` with an explicit `is_demo` flag and clearly mark inactive modules with `PLANNED` / `DEMO` badges.
- **Reasoning:** Cybersecurity tools must never mislead operators with fabricated alerts or fake network activity. Distinguishing live local diagnostics from Phase 2+ placeholders establishes trust from Phase 1 onward.

## ADR-006: Minimal Phase 1 Dependency Footprint
- **Decision:** Install only foundation packages (`PySide6`, `pyqtgraph`, `SQLAlchemy`, `pydantic`, `pydantic-settings`, `python-dotenv`, `pytest`, `ruff`) in Phase 1, deferring `torch`, `scikit-learn`, `langgraph`, `langchain`, `ollama`, `fastapi`, `pandas`, and `scapy` to their respective implementation phases.
- **Reasoning:** Keeps installation fast, reduces surface area during shell stabilization, and avoids carrying unused multi-gigabyte ML dependencies before Phase 2–3.
