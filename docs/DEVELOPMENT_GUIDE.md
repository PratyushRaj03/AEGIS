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

On startup, AEGIS creates `data/aegis.db` (SQLite schema `7.0.0-phase7`), `data/raw_datasets/`, `data/processed_datasets/`, `data/captures/`, `data/models/`, `data/experiments/`, `data/threat_intel/`, `data/reports/`, and `logs/aegis.log` automatically, runs `PRAGMA quick_check` health verification, and recovers any orphaned interrupted background runs safely.

---

## 3. Importing Captures & Cybersecurity Datasets

### Offline PCAP / PCAPNG Import
1. Open **Network Monitor** from the left sidebar.
2. Click **Import PCAP / PCAPNG** and select a local `.pcap` or `.pcapng` file.
3. Ingestion runs on a background `QThread` worker (`PcapImportWorker`) with live progress and a **Cancel Job** button.
4. Once complete, view **Traffic Visualization** (`PyQtGraph` plots), **Flow Explorer** (search/sort/inspect directional metadata), and **Capture & Background Job History**.

### Public Dataset Import (`CICIDS2017` / `UNSW-NB15` / Custom CSV)
1. Open **Network Monitor -> Datasets / Import History** to view official source URLs, license terms, and manual download instructions for `CICIDS2017` and `UNSW-NB15`.
2. Select a dataset type (`Auto-Detect`, `CICIDS2017`, `UNSW-NB15`, or `Custom CSV`) and click **Import CSV Dataset**.
3. AEGIS copies the raw CSV to `data/raw_datasets/`, inspects missing/`+/-inf`/duplicate/imbalance metrics, writes a normalized CSV to `data/processed_datasets/`, and displays the full inspection & normalization audit log.

### Training & Evaluating ML Models (`Model Laboratory`)
1. Ensure at least one labeled CSV dataset (e.g., `CICIDS2017` or `UNSW-NB15`) has been imported locally via **Network Monitor**.
2. Open **Model Laboratory -> Training Workspace**, choose the imported dataset, algorithm (`random_forest`, `extra_trees`, `hist_gradient_boosting`, or `isolation_forest`), split strategy, and random seed, then click **Start Training Job**.
3. Inspect **Train / Validation / Final Test** metrics, confusion matrix, feature importances, and leakage audit in **Evaluation Workspace**, and validate/activate artifacts in **Model Registry** (`data/models/*.joblib`).
4. In **Network Monitor -> Flow Explorer**, select a validated model and click **Evaluate Flows (ML)** to score imported PCAP flows with traceable `FlowPrediction` records.

### Running Individual Defensive AI Agents (`AI Agents`)
1. Open **AI Agents** from the left sidebar to inspect the 6 independent defensive agents.
2. Optionally click **Check Ollama** to probe a local Ollama daemon (`http://127.0.0.1:11434`); when disabled or unreachable, agents automatically execute in `deterministic_fallback` mode.
3. For **Threat Intelligence Agent**, optionally populate `data/threat_intel/local_indicators.json` with verified IOCs inside `"indicators"`.
4. Select an agent, review/edit JSON parameters, and click **Run Selected Agent** to execute via background `QThread` (`AgentExecutionWorker`), inspecting findings, reasoning, traceable evidence IDs, and persisted **Execution History**.

### Running Coordinated LangGraph Investigations (`Investigation Lab`)
1. Open **Investigation Lab** from the left sidebar to inspect live local context readiness (flows, validated ML models, logs, local IOCs).
2. Enter an investigation title, workflow preset (`Full Investigation`, `Network Triage`, `ML Threat Audit`, `Log Security Audit`, or `IOC Enrichment`), optional focus indicators, max graph steps (`3`–`25`), and timeout (`5`–`600` seconds), then click **Launch Investigation**.
3. Track the `StateGraph` supervisor's routing rationale and agent steps in **Agent Execution Timeline**, inspect traceable findings/evidence/recommendations, and revisit past cases in **Investigation History**.

---

## 4. Testing & Code Quality

### Running the Test Suite & Quality Checks

Run the automated test suite, linter, bytecode check, and dependency audit before every commit:

```powershell
# Run Pytest unit, security hardening, and UI integration tests
.\.venv\Scripts\pytest.exe

# Run Ruff lint checks, compile check, and pip dependency integrity
.\.venv\Scripts\ruff.exe check .
.\.venv\Scripts\python.exe -m compileall -q app
.\.venv\Scripts\pip.exe check
```

### Testing & Security Notes
- All automated tests use small synthetic PCAP/PCAPNG, CSV, and model fixtures generated inside isolated `tmp_path` directories; no user datasets, `.joblib` artifacts, or production SQLite databases are modified.
- `tests/test_phase8_security_hardening.py` explicitly verifies path traversal/symlink containment, `RestrictedModelUnpickler` pickle gadget rejection, CSV header/cell formula neutralization, SSRF blocking, secret redaction, SQLite integrity/downgrade guards, and stubborn worker shutdown handling.
- UI tests in `tests/test_application.py`, `tests/test_network_ui.py`, `tests/test_ui_redesign.py`, `tests/test_soc_operations_upgrade.py`, `tests/test_liquid_glass_ui.py`, and `tests/test_phase8_security_hardening.py` run with `QT_QPA_PLATFORM=offscreen` via `tests/conftest.py`.
- Set `AEGIS_REDUCED_MOTION=1` or toggle **Reduced Motion** in **Settings** to disable Liquid Glass page cross-fade and `GlassToggle` animations globally.

---

## 5. Git & Change Management Workflow

1. **Branching:** `main` holds approved, tested milestone releases (currently Phase 7 via `--no-ff` merge `1f51b0a`). Develop new phases on feature branches (e.g., `feat/phase3-ml-detection`, `feat/phase4-ai-agents`, `feat/phase5-orchestration`, `feat/phase6-ml-agent-integration`, `feat/phase7-incident-reporting`, preserved as backups) and validate before merging.
2. **Atomic Commits:** Commit each logical subsystem separately with structured Conventional Commit messages (`What`, `Why`, `Affected modules`, `Tests executed`).
3. **History Safety:** Never force-push or rewrite pushed history.
4. **Documentation Rule:** Update `README.md`, `CHANGELOG.md`, `docs/PROJECT_LOG.md`, and `docs/PHASE_LOG.md` at the close and merge of every phase.

---

## 6. Standalone Windows Packaging & Release Validation (Phase 8.3–8.4)

```powershell
# 1. Install build-only PyInstaller dependency inside .venv (Inno Setup 6 installed via winget)
.\.venv\Scripts\pip.exe install -r packaging\requirements-packaging.txt

# 2. Build dist/AEGIS/AEGIS.exe, dist/installer/AEGIS_Setup_0.8.3.exe, and dist/installer/SHA256SUMS.txt
powershell -ExecutionPolicy Bypass -File packaging\build_release.ps1

# 3. Run clean-environment installer lifecycle validation (install, self-check, GUI boot, upgrade, uninstall, reinstall)
powershell -ExecutionPolicy Bypass -File scripts\validate_installer_lifecycle.ps1
```

---

## 7. Phase 9 SQLite Schema v9 Migrations, Rollback & Feature Notes

- **Schema `9.0.0-phase9`:** Opening an existing Phase 1–8 database (`data/aegis.db`) automatically creates a consistent SQLite snapshot in `data/backups/pre_upgrade_<prior>_<timestamp>.db` before applying additive Phase 9 tables and `trained_models` governance columns (`promotion_stage`, `is_calibrated`, `calibration_method`, `custom_threshold`).
- **Safe Rollback:** `DatabaseManager.rollback_phase9_schema(target_version="7.0.0-phase7")` drops Phase 9 additive tables cleanly while preserving all Phase 1–8 incidents, investigations, evidence, reports, flows, and trained models.
- **Public Threat Feeds Offline Testing:** Use `ThreatIntelService.ingest_local_feed_snapshot(feed_key, path)` to load local KEV/URLhaus/ThreatFox/Feodo JSON/CSV files completely offline; live external feed sync remains blocked unless `opt_in_external=True` is passed explicitly.

---

## 8. Phase 10 Autonomous SOC Intelligence (`10.0.0-phase10`)

- **Schema & Safe Rollback:** `DatabaseManager` automatically upgrades Phase 1–9 SQLite stores to `10.0.0-phase10` with pre-upgrade snapshots and provides `rollback_phase10_schema(target_version="9.0.0-phase9")`.
- **Staging Build Isolation:** When building `v0.10.0` verification executables and installers, invoke `packaging\build_release.ps1 -Version "0.10.0" -StagingRoot "dist\staging_v0.10.0"` and `scripts\validate_installer_lifecycle.ps1` so released `v0.8.3` (`dist/AEGIS/`, `dist/installer/`) and `v0.9.0` (`dist/staging_v0.9.0/`) artifacts remain untouched.
- **Database Recovery & Acceptance Verification:** Phase 10 acceptance tests (`tests/test_phase10_release_acceptance.py`) validate `7.0.0-phase7 -> 9.0.0-phase9 -> 10.0.0-phase10` upgrades, pre-upgrade backup restoration, crash recovery (`recover_interrupted_runs()`), sustained bounded-queue monitor behavior, SSRF/feed/secret-redaction guards, and PDF/JSON exports. See [PHASE10_WINDOWS_RELEASE_ACCEPTANCE.md](PHASE10_WINDOWS_RELEASE_ACCEPTANCE.md).
