# AEGIS System Architecture

## 1. Architectural Principles

AEGIS is structured as a layered, modular native desktop application designed to grow from a Phase 1 shell into a multi-agent autonomous cybersecurity workstation without tangling UI code with ML, database, or AI orchestration logic.

Core design principles:
1. **Strict UI/Logic Separation:** `app/ui/` imports immutable snapshots and service interfaces from `app/services/` and never embeds raw SQL queries, file-parsing logic, or future ML inference code.
2. **Honest Telemetry Provenance:** Every metric card and event record carries explicit provenance (`is_demo` / `LIVE` vs `PLACEHOLDER`), preventing accidental confusion between real diagnostics and unimplemented features.
3. **Fail-Safe Configuration & Redacted Observability:** Configuration is validated on startup via Pydantic (`AppSettings`), and every log line passes through `SensitiveDataFilter` before reaching disk or stdout.
4. **Local-First Persistence:** Application metadata, events, and future investigation state are persisted locally in SQLite (`data/aegis.db`) using SQLAlchemy 2.0.

---

## 2. Application Layers & Module Responsibilities

```text
+-------------------------------------------------------------------+
|                        Presentation Layer                         |
|   app/ui/main_window.py, components/, pages/, dialogs/, themes/   |
+-------------------------------------------------------------------+
                                  |
                                  v  (consumes SystemStatusSnapshot)
+-------------------------------------------------------------------+
|                       Service & Domain Layer                      |
|               app/services/system_status.py (+ future             |
|       network_service, detection_service, agent_bridge)           |
+-------------------------------------------------------------------+
          |                                         |
          v                                         v
+--------------------------+        +-------------------------------+
|    Persistence Layer     |        |      Core & Config Layer      |
|  app/database/           |        |  app/core/ (paths, lifecycle, |
|  (DatabaseManager, ORM)  |        |  exceptions) & app/config/    |
+--------------------------+        +-------------------------------+
```

### Layer Breakdown
- **`app/main.py` & `run.py`:** Application entrypoints responsible for creating `QApplication`, applying the Fusion dark theme stylesheet, bootstrapping `ApplicationContext`, and ensuring clean shutdown.
- **`app/core/`:**
  - `paths.py`: Resolves `PROJECT_ROOT`, `data/`, `logs/`, `assets/`, and database paths (`AEGIS_BASE_DIR` overridable for tests).
  - `exceptions.py`: Domain exception hierarchy (`AegisError`, `ConfigurationError`, `DatabaseError`, `InitializationError`, `ServiceError`).
  - `application.py`: Coordinates startup sequence (`load_settings` -> `ensure_directories` -> `configure_logging` -> `DatabaseManager.initialize` -> `SystemStatusService`).
- **`app/config/`:**
  - `settings.py`: `AppSettings(BaseSettings)` loading `.env` and `AEGIS_*` environment variables with `safe_summary()` redaction.
  - `logging_config.py`: `RotatingFileHandler` + `SensitiveDataFilter` supporting `DEBUG`, `INFO`, `WARNING`, and `ERROR`.
- **`app/database/`:**
  - `database.py`: `DatabaseManager` managing SQLAlchemy engine, WAL pragmas, transactional `session_scope()`, metadata upsert, and event logging.
  - `models/metadata.py`: `AppMetadata` and `SystemEventRecord` ORM models.
- **`app/services/`:**
  - `system_status.py`: Defines `MODULES` (the 10 navigation descriptors), `SystemStatusSnapshot`, and `SystemStatusService`.
- **`app/ui/`:**
  - `themes/dark_theme.py`: Centralized color palette (`COLORS`) and Qt Style Sheet (`build_dark_stylesheet()`).
  - `resources/icons.py`: High-DPI `QtSvg` vector icon generator.
  - `components/`: Reusable `SidebarNav`, `TopHeader`, `MetricCard`, `SectionPanel`, `StatusBadge`, `EmptyStateWidget`.
  - `pages/`: `CommandCenterPage`, `SystemLogsPage`, `SettingsPage`, `ModulePlaceholderPage`.
  - `dialogs/`: `AboutDialog`.

---

## 3. Future AI & Telemetry Architecture (Phases 2–5)

In upcoming phases, the service layer will expand without altering the UI shell contract:
- **Telemetry Ingestion (Phase 2):** Authorized `Scapy` packet/flow workers running in dedicated background threads/workers emitting structured flow records into SQLite and `PyQtGraph` buffers.
- **ML Detection Pipeline (Phase 3):** `PyTorch` and `Scikit-learn` inference services wrapped behind a local `DetectionService`, publishing scored anomalies and model metrics into `Threat Detection` and `Model Laboratory`.
- **Internal AI Service & Multi-Agent Graph (Phase 5):** A local `FastAPI` bridge connecting the PySide6 desktop client to `LangGraph` agent workflows backed by local `Ollama` LLMs, streaming auditable investigation steps into `Investigation Lab` and `AI Agents` while logging every tool invocation to the rotating audit log.
