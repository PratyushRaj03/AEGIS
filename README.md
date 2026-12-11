# AEGIS — Autonomous Cyber Threat Investigation System

AEGIS is a standalone, native desktop cybersecurity intelligence workstation built with **Python** and **PySide6**. Designed for security analysts and incident responders, AEGIS combines deterministic local telemetry, machine learning anomaly detection, and local multi-agent AI investigation workflows inside an offline-capable desktop application.

> **Current Status:** **Phase 2 Complete & Merged to `main`** (`82897c7`) — Telemetry Foundation, Dataset Acquisition & Network Traffic Analysis.
> Machine learning model training, deep learning, LangGraph orchestration, and local LLM execution are intentionally scoped for Phases 3–5 and remain unstarted.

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
| **Phase 3** | Custom anomaly detection & classification models (`PyTorch`, `Scikit-learn`), Model Laboratory evaluation | Planned |
| **Phase 4** | Investigation Lab timeline & entity correlation, local Threat Intelligence IOC enrichment | Planned |
| **Phase 5** | Multi-agent `LangGraph` + `Ollama` orchestration, internal `FastAPI` AI bridge, automated Incident Reports | Planned |

---

## Technology Stack

### Installed (Phases 1 & 2)
- **Language:** Python 3.13.7 (compatible with Python 3.11+)
- **Desktop GUI & Charts:** PySide6 `6.12.1`, PyQtGraph `0.14.0`, NumPy `2.5.5`
- **Packet & Dataset Engineering:** Scapy `2.8.0` (streaming `PcapReader`/`PcapNgReader`), Pandas `3.1.2`
- **Database & ORM:** SQLite (WAL mode) + SQLAlchemy `2.1.10`
- **Configuration & Validation:** Pydantic `2.14.4`, `pydantic-settings` `2.16.4`, `python-dotenv` `1.2.4`
- **Testing & Quality:** Pytest `9.2.0`, Ruff `0.17.6`

### Future Integrations (Phases 3–5)
- **ML & Deep Learning:** PyTorch, Scikit-learn
- **AI & Orchestration:** LangGraph, LangChain, Ollama, FastAPI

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

### System Logs — Search, Timestamp & Auto-Refresh
![AEGIS System Logs](assets/images/system_logs_preview.png)

---

## Project Structure

```text
AEGIS/
├── app/
│   ├── main.py                  # Qt application bootstrap and dark theme setup
│   ├── config/                  # Pydantic settings and redacted rotating logger
│   ├── core/                    # Path resolution, exceptions, lifecycle bootstrap
│   ├── database/                # SQLite DatabaseManager, schema upgrades, ORM models
│   ├── datasets/                # Catalog (CICIDS2017/UNSW-NB15), inspector, normalizer
│   ├── schemas/                 # StandardFlowFeatures and source mapping adapters
│   ├── services/                # SystemStatusService, TelemetryService, DatasetService
│   ├── telemetry/               # Streaming PCAP ingestor, flow extractor, privacy policy
│   ├── workers/                 # QObject/QThread background workers & coordinator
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

- **Active Phase:** Phase 2 Complete & Merged to `main` (`v0.2.0`, merge commit `82897c7`, `feat/phase2-telemetry` retained as backup)
- **Repository:** [https://github.com/PratyushRaj03/AEGIS](https://github.com/PratyushRaj03/AEGIS)
- **Next Step:** Phase 3 — Custom ML Anomaly Detection & Classification Models (unstarted; awaiting explicit authorization).
