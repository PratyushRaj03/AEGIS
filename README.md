# AEGIS — Autonomous Cyber Threat Investigation System

AEGIS is a standalone, native desktop cybersecurity intelligence workstation built with **Python** and **PySide6**. Designed for security analysts and incident responders, AEGIS combines deterministic local telemetry, machine learning anomaly detection, and local multi-agent AI investigation workflows inside an offline-capable desktop application.

> **Current Status:** **Phase 10 Complete on `feat/phase10-autonomous-soc-intelligence` (`v0.10.0`, schema `10.0.0-phase10`; Phase 9 audited on `feat/phase9-advanced-threat-intelligence` `d28bb6c`; Phase 8 on `main` `83e93da`)** — Authorized live/controlled telemetry monitoring, 7 deterministic behavioral detection rules, explainable 0–100 risk prioritization, asset & entity inventory, structured case checklists/milestones/packages, full explainability & controlled curation loop, SOC Command Center trend visualizations, and `122` passing tests.

---

## Purpose

Modern security analysts often juggle fragmented CLI tools, browser tabs, and cloud-dependent dashboards. AEGIS provides a unified, local-first desktop workstation engineered to:

- Maintain a strict separation between **verified local telemetry** and **future/placeholder intelligence panels** (never fabricating security alerts).
- Support privacy-preserving offline PCAP/PCAPNG analysis and bidirectional flow extraction without storing packet payloads.
- Provide a reproducible CSV dataset inspection and normalization framework (`CICIDS2017`, `UNSW-NB15`, and custom flow CSVs) mapping into a standardized internal schema (`StandardFlowFeatures`).
- Prepare auditable data pipelines for future custom ML models (PyTorch, Scikit-learn) and multi-agent AI workflows (LangGraph, Ollama).

---

## Multi-Phase Roadmap

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 1** | Repository initialization, core config/logging, SQLite metadata store, dark PySide6 workstation shell, 10-module navigation, unit & UI tests | **Complete** |
| **Phase 2** | Streaming PCAP/PCAPNG ingestion (`Scapy`), bidirectional flow extraction, `CICIDS2017`/`UNSW-NB15` dataset framework (`Pandas`), `StandardFlowFeatures`, `PyQtGraph` Network Monitor, enhanced `System Logs` | **Complete & Merged (`main`)** |
| **Phase 3** | CPU-friendly ML threat classification (`RandomForest`, `ExtraTrees`, `HistGradientBoosting`), `IsolationForest` anomaly detection, leakage-safe splitting, SHA-256 model registry, `Cross-Dataset Audit`, `Generalization Analysis` (Phase 3.5), `Model Laboratory` UI, and security/reliability audit | **Complete & Merged (`main` · `3e5fe64`)** |
| **Phase 4** | 6 independent defensive AI agents (`Network Monitoring`, `Threat Detection`, `Log Analysis`, `Threat Intelligence`, `Investigation`, `Incident Response`), offline Threat Intel store, optional local `Ollama` fallback, SQLite `agent_runs` tracking (`4.0.0-phase4`), and `AI Agents` desktop workbench | **Complete & Merged (`main` · `40de286`)** |
| **Phase 5** | `LangGraph` `1.3.3` supervisor-led `StateGraph` orchestration (`app/orchestration/`), adaptive conditional routing with loop/timeout/cancel guards, SQLite `investigations` persistence (`5.0.0-phase5`), and functional `Investigation Lab` desktop workbench | **Complete & Merged (`main` · `72220d9`)** |
| **Phase 6** | End-to-end ML + LangGraph integration (`ml_inference` node -> 6 agents -> `finalize`), `FlowPrediction` deduplication & `experiment_id`/`evaluation_uid` provenance, `ThreatDetectionAgent` explanations & multi-flow attribute clustering, 5-tier epistemic separation (`6.0.0-phase6`), and upgraded `Investigation Lab` model/explanation/fact-vs-prediction UI | **Complete & Merged (`main` · `7fa2679`)** |
| **Phase 7** | Incident lifecycle & centralized SHA-256 evidence registry (`incidents`, `incident_evidence`, `incident_notes`, `incident_history`, `incident_reports`, schema `7.0.0-phase7`), Investigation Lab incident conversion/linking, 17-section ReportLab PDF & JSON reporting engine, and `Incident Reports` desktop workspace | **Complete & Merged (`main` · `1f51b0a`)** |
| **UI Milestone** | Liquid Glass desktop design system (`Glass*` components, Windows 11 dark frame, reduced-motion accessibility, `AnimatedPageStack`), full 10-page integration including `Threat Detection` & `Threat Intelligence`, and CICIDS2017/UNSW-NB15 label taxonomy expansion | **Complete & Merged (`main` · `2bc4fe9`)** |
| **Phase 8.1** | Comprehensive security audit & production hardening (`app/core/security.py`, TOCTOU-free `RestrictedModelUnpickler`, SSRF/redirect/DNS filtering, bounded PCAP/CSV/TI pipelines, SQLite integrity & redaction, worker signal-detachment & shutdown safety) | **Complete & Merged (`main` · `b497f19`)** |
| **Phase 8.2–8.4** | Performance optimization, standalone Windows PyInstaller executable (`AEGIS.exe`), Inno Setup 6 per-user installer (`AEGIS_Setup_0.8.3.exe`), clean-env lifecycle verification | **Complete & Merged (`main` · `83e93da`)** |
| **Phase 9** | Advanced ML evaluation/calibration/drift (`app/ml/advanced_evaluation.py`), free public TI feeds (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo`), cross-source correlation (`CorrelationEngine`), LangGraph shared blackboard & contradiction/gap checks, Liquid Glass dashboards/graphs/feedback (`v0.9.0`, schema `9.0.0-phase9`), and DB upgrade/rollback tests | **Complete & Audited (`feat/phase9-advanced-threat-intelligence`)** |
| **Phase 10** | Authorized live/replay telemetry monitor (`LiveMonitorService`), 7 deterministic behavioral rules (`DetectionRulesService`), explainable 0–100 risk scoring (`RiskScoringService`), asset/entity inventory (`AssetInventoryService`), case checklists/milestones/packages, full explainability & controlled curation loop, and SOC Command Center PyQtGraph trends (`v0.10.0`, schema `10.0.0-phase10`) | **Complete (`feat/phase10-autonomous-soc-intelligence`)** |
| **Phase 10.10** | Windows `v0.10.0` release acceptance & deployment validation (`dist/staging_v0.10.0/installer/AEGIS_Setup_0.10.0.exe`, `SHA256SUMS.txt`, isolated installer lifecycle, `7 -> 9 -> 10` DB upgrade/recovery, security & benchmark audits) | **Complete (`feat/phase10-windows-release-acceptance`)** |

---

## Technology Stack

### Installed (Phases 1–7)
- **Language:** Python 3.13.7 (compatible with Python 3.11+)
- **Reporting & Exports:** ReportLab `5.1.3`, Pillow `13.0.0` (17-section PDF & JSON exports with SHA-256 verification)
- **Multi-Agent Orchestration:** LangGraph `1.3.3`, LangChain-Core `1.9.4`, `langgraph-checkpoint` `4.3.2` (optional local Ollama via stdlib HTTP adapter)
- **Desktop GUI & Charts:** PySide6 `6.12.1`, PyQtGraph `0.14.0`, NumPy `2.5.5`
- **Machine Learning:** Scikit-learn `1.10.0`, SciPy `1.18.1`, Joblib `1.6.0`
- **Packet & Dataset Engineering:** Scapy `2.8.0` (streaming `PcapReader`/`PcapNgReader`), Pandas `3.1.2`
- **Database & ORM:** SQLite (WAL mode) + SQLAlchemy `2.1.10`
- **Configuration & Validation:** Pydantic `2.14.4`, `pydantic-settings` `2.16.4`, `python-dotenv` `1.2.4`
- **Testing & Quality:** Pytest `9.2.0`, Ruff `0.17.6`

### Future Integrations (Phases 4–5)
- **Deep Learning & Agents:** PyTorch (optional Phase 3+ extension), LangGraph, LangChain, Ollama, FastAPI

---

## Installation & Running Locally

```powershell
# 1. Clone the repository
git clone https://github.com/PratyushRaj03/AEGIS.git
cd AEGIS

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install pinned dependencies
pip install -r requirements.txt

# 4. (Optional) Create local environment overrides
Copy-Item .env.example .env

# 5. Launch the desktop application
python run.py
```

### Running Tests and Linting

```powershell
.\.venv\Scripts\pytest.exe
.\.venv\Scripts\ruff.exe check .
```

---

## Screenshots

### Command Center
![AEGIS Command Center](assets/images/command_center_preview.png)

### Network Monitor — PyQtGraph Telemetry Visualizations
![AEGIS Network Monitor Charts](assets/images/network_monitor_charts_preview.png)

### Network Monitor — Bidirectional Flow Explorer & Schema Inspector
![AEGIS Network Monitor Flows](assets/images/network_monitor_flows_preview.png)

### Network Monitor — Dataset Catalog, Class Imbalance & Normalization Explorer
![AEGIS Network Monitor Datasets](assets/images/network_monitor_datasets_preview.png)

### Model Laboratory — Evaluation Workspace
![AEGIS Model Laboratory Evaluation](assets/images/model_laboratory_eval_preview.png)

### Model Laboratory — Honest Empty State (No Local Models Yet)
![AEGIS Model Laboratory Empty](assets/images/model_laboratory_empty_preview.png)

### Network Monitor — Flow Explorer with ML Predictions
![AEGIS Network Monitor ML Inference](assets/images/network_monitor_ml_preview.png)

### System Logs — Search, Timestamp & Auto-Refresh
![AEGIS System Logs](assets/images/system_logs_preview.png)

---

## Project Structure

```text
AEGIS/
├── app/
│   ├── main.py                  # Qt application bootstrap and dark theme setup
│   ├── __init__.py
│   ├── agents/                  # 6 independent defensive AI agents & optional Ollama adapter
│   ├── config/                  # Pydantic settings and redacted rotating logger
│   ├── core/                    # Path resolution, exceptions, lifecycle bootstrap
│   ├── database/                # SQLite DatabaseManager, schema upgrades, ORM models
│   ├── datasets/                # Catalog (CICIDS2017/UNSW-NB15), inspector, normalizer
│   ├── ml/                      # Preprocessing, leakage-safe splitting, trainers, evaluator, registry
│   ├── orchestration/           # LangGraph StateGraph supervisor, state schema, conditional routing
│   ├── schemas/                 # StandardFlowFeatures and source mapping adapters
│   ├── services/                # SystemStatus, Telemetry, Dataset, ML, Agent, and Orchestration services
│   ├── telemetry/               # Streaming PCAP ingestor, flow extractor, privacy policy
│   ├── workers/                 # QObject/QThread background ingestion & ML workers
│   └── ui/                      # PySide6 MainWindow, components, pages, dialogs, themes
├── assets/                      # Icons and UI preview screenshots
├── docs/                        # Architecture, decisions, dev guide, phase/project logs
├── logs/                        # Local rotating log output (.gitignored except .gitkeep)
├── scripts/                     # Utility scripts directory
├── tests/                       # Pytest unit and UI integration test suite
├── .env.example                 # Safe environment variable template
├── pyproject.toml               # Ruff and Pytest project configuration
├── requirements.txt             # Pinned dependency lock list
└── run.py                       # Root launcher script
```

---

## Project Status

- **Active Phase:** Phase 9 Complete on `feat/phase9-advanced-threat-intelligence` (`v0.9.0`, schema `9.0.0-phase9`; `main` synchronized at `83e93da`)
- **Repository:** [https://github.com/PratyushRaj03/AEGIS](https://github.com/PratyushRaj03/AEGIS)
- **Documentation & Guides:** [Windows Install Guide](docs/WINDOWS_INSTALL_GUIDE.md) • [User Guide](docs/USER_GUIDE.md) • [Release Notes v0.8.3](docs/RELEASE_NOTES_v0.8.3.md) • [SECURITY.md](docs/SECURITY.md) • [ML_GENERALIZATION_REPORT.md](docs/ML_GENERALIZATION_REPORT.md) • [ARCHITECTURE.md](docs/ARCHITECTURE.md)
- **Next Step:** Awaiting explicit user review and merge authorization for `feat/phase9-advanced-threat-intelligence`.
