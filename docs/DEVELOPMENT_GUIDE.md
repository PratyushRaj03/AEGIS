# AEGIS Development Guide

## 1. Environment Setup

AEGIS targets **Python 3.11+** (developed and verified on Python 3.13.7).

```powershell
# Create virtual environment
python -m venv .venv

# Activate virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Install pinned dependencies
pip install -r requirements.txt
```

Optionally copy `.env.example` to `.env` to customize local settings such as `AEGIS_LOG_LEVEL` or `AEGIS_WORKSPACE_NAME`. Never commit `.env` or secrets.

---

## 2. Running the Application

From the repository root:

```powershell
.\.venv\Scripts\python.exe run.py
```

Or via module execution:

```powershell
.\.venv\Scripts\python.exe -m app.main
```

On startup, AEGIS creates `data/aegis.db` (SQLite) and `logs/aegis.log` (rotating file log) automatically.

---

## 3. Testing & Code Quality

Run the automated test suite and linter before every commit:

```powershell
# Run Pytest unit and UI integration tests
.\.venv\Scripts\pytest.exe

# Run Ruff lint checks
.\.venv\Scripts\ruff.exe check .

# Check formatting with Ruff
.\.venv\Scripts\ruff.exe format --check .
```

### Testing Notes
- UI tests in `tests/test_application.py` use `QT_QPA_PLATFORM=offscreen` via `tests/conftest.py` so they run reliably in headless CI and local terminals.
- `isolated_context` creates temporary `data/` and `logs/` directories per test and disposes SQLite engines and log file handlers cleanly on teardown.

---

## 4. Git & Change Management Workflow

1. **Branching:** `main` holds verified phase milestones. Substantial Phase 2+ features should be developed on feature branches (e.g., `feat/network-telemetry`) and merged back cleanly.
2. **Atomic Commits:** Commit each logical unit of work separately (core, database, UI components, tests, docs) rather than bundling unrelated changes.
3. **Commit Message Convention:**
   Use Conventional Commit prefixes (`feat:`, `feat(ui):`, `fix(core):`, `chore:`, `test:`, `docs:`) with a structured commit body covering:
   - What was changed
   - Why the change was required
   - Which modules were affected
   - What tests were executed
4. **History Safety:** Never force-push or rewrite pushed history on `main`.
5. **Documentation Rule:** Update `CHANGELOG.md`, `docs/PROJECT_LOG.md`, and `docs/PHASE_LOG.md` at the close of every development phase.
