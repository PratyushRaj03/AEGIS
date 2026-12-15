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

On startup, AEGIS creates `data/aegis.db` (SQLite schema `5.0.0-phase5`), `data/raw_datasets/`, `data/processed_datasets/`, `data/captures/`, `data/models/`, `data/experiments/`, `data/threat_intel/`, and `logs/aegis.log` automatically, and recovers any orphaned interrupted background runs safely.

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
2. Enter an investigation title, workflow preset (`Full Investigation`, `Network Triage`, `ML Threat Audit`, `Log Security Audit`, `IOC Enrichment`, or `Custom Investigation`), optional focus indicators, max graph steps (`3`–`25`), and timeout (`5`–`600` seconds), then click **Launch Investigation**.
3. Track the `StateGraph` supervisor's routing rationale and agent steps in **Agent Execution Timeline**, inspect traceable findings/evidence/recommendations (double-click evidence rows for `_EvidenceItemDialog`), compare two stored investigations in **Compare Investigations**, and revisit past cases in **Investigation History**.

### Threat Detection & Threat Intelligence Workstations
1. **Threat Detection:** Select a validated model, click **Verify Integrity** or **Score Persisted Flows**, filter predictions by IP, flow ID, class, model, protocol, or date range, inspect score separation (`Probability` vs `IsolationForest Outlier Score`) and canonical feature drivers, and export CSV/JSON or launch Investigations / `Suspected` Incidents.
2. **Threat Intelligence:** Manage `data/threat_intel/local_indicators.json` (IPv4, IPv6, CIDR, Domain, URL, Hash), import `.json`/`.csv` indicator files, run offline/opt-in public IOC enrichment (private IPs stay local), and pass indicators directly to **AI Agents**, **Investigation Lab**, or **Incident Reports**.

---

## 4. Testing & Code Quality

Run the automated test suite and linter before every commit:

```powershell
# Run Pytest unit and UI integration tests (uses synthetic offline fixtures)
.\.venv\Scripts\pytest.exe

# Run Ruff lint checks
.\.venv\Scripts\ruff.exe check .
```

### Testing Notes
- All automated tests use small synthetic PCAP/PCAPNG and CSV fixtures generated inside `tmp_path`; no external network access or large dataset downloads are required.
- UI tests in `tests/test_application.py`, `tests/test_ui_redesign.py`, and `tests/test_network_ui.py` run with `QT_QPA_PLATFORM=offscreen` via `tests/conftest.py`.
- Full CICIDS2017 CSVs stored locally under `dataset/GeneratedLabelledFlows/TrafficLabelling/` (gitignored) can be imported directly via `Network Monitor` (`cp1252` WebAttacks en-dash decoding & trailing blank-row cleanup handled automatically).

---

## 5. Git & Change Management Workflow

1. **Branching:** `main` holds approved, tested milestone releases (currently Phase 7 via `--no-ff` merge `1f51b0a`). Develop new phases on feature branches (e.g., `feat/phase3-ml-detection`, `feat/phase4-ai-agents`, `feat/phase5-orchestration`, `feat/phase6-ml-agent-integration`, `feat/phase7-incident-reporting`, preserved as backups) and validate before merging.
2. **Atomic Commits:** Commit each logical subsystem separately with structured Conventional Commit messages (`What`, `Why`, `Affected modules`, `Tests executed`).
3. **History Safety:** Never force-push or rewrite pushed history.
4. **Documentation Rule:** Update `README.md`, `CHANGELOG.md`, `docs/PROJECT_LOG.md`, and `docs/PHASE_LOG.md` at the close and merge of every phase.
