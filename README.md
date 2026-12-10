# AEGIS — Autonomous Cyber Threat Investigation System

AEGIS is a standalone, native desktop cybersecurity intelligence workstation built with **Python** and **PySide6**. Designed for security analysts and incident responders, AEGIS combines deterministic local telemetry, machine learning anomaly detection, and local multi-agent AI investigation workflows inside an offline-capable desktop application.

> **Current Status:** **Phase 1 Complete** — Project Foundation, GitHub Initialization & Desktop Application Shell.
> Machine learning models, live packet capture, LangGraph orchestration, and local LLM execution are intentionally scoped for Phases 2–5 and are clearly marked as planned placeholders in the UI.

---

## Purpose

Modern security analysts often juggle fragmented CLI tools, browser tabs, and cloud-dependent dashboards. AEGIS provides a unified, local-first desktop workstation engineered to:

- Maintain a strict separation between **verified local telemetry** and **future/placeholder intelligence panels** (never fabricating security alerts).
- Support authorized network traffic analysis, security log correlation, and local IOC enrichment.
- Integrate custom ML models (PyTorch, Scikit-learn) alongside controllable multi-agent AI workflows (LangGraph, LangChain, Ollama) with full audit logging.

---

## Planned Features (Multi-Phase Roadmap)

| Phase | Scope | Status |
| :--- | :--- | :--- |
| **Phase 1** | Repository initialization, core config/logging, SQLite metadata store, dark PySide6 workstation shell, 10-module navigation, unit & UI tests | **Complete** |
| **Phase 2** | Authorized network telemetry & PCAP ingestion (`Scapy`), `PyQtGraph` live visualization widgets | Planned |
| **Phase 3** | Custom anomaly detection & classification models (`PyTorch`, `Scikit-learn`), Model Laboratory evaluation | Planned |
| **Phase 4** | Investigation Lab timeline & entity correlation, local Threat Intelligence IOC enrichment | Planned |
| **Phase 5** | Multi-agent `LangGraph` + `Ollama` orchestration, internal `FastAPI` AI bridge, automated Incident Reports | Planned |

---

## Technology Stack

### Phase 1 Foundation (Installed)
- **Language:** Python 3.13.7 (compatible with Python 3.11+)
- **Desktop GUI:** PySide6 `6.12.1` (Qt for Python, `QtSvg` inline vector icons, Fusion dark QSS theme)
- **Plotting Foundation:** PyQtGraph `0.14.0`
- **Database & ORM:** SQLite + SQLAlchemy `2.1.10`
- **Configuration & Validation:** Pydantic `2.14.4`, `pydantic-settings` `2.16.4`, `python-dotenv` `1.2.4`
- **Testing & Quality:** Pytest `9.2.0`, Ruff `0.17.6`

### Future Integrations (Phases 2–5)
- **ML & Data:** PyTorch, Scikit-learn, Pandas, NumPy
- **Network Analysis:** Scapy (authorized capture & PCAP inspection)
- **AI & Orchestration:** LangGraph, LangChain, Ollama, FastAPI

---

## Installation & Running Locally

### Prerequisites
- Python 3.11+ (verified on Python 3.13.7)
- Git

### Setup

```powershell
# 1. Clone the repository
git clone https://github.com/PratyushRaj03/AEGIS.git
cd AEGIS

# 2. Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install pinned Phase 1 dependencies
pip install -r requirements.txt

# 4. (Optional) Create local environment overrides
Copy-Item .env.example .env

# 5. Launch the desktop application
python run.py
```

### Running Tests and Linting

```powershell
pytest
ruff check .
```

---

## Screenshots

### Command Center (Phase 1 Shell)
![AEGIS Command Center](assets/images/command_center_preview.png)

### System Logs Diagnostics View
![AEGIS System Logs](assets/images/system_logs_preview.png)

### Planned Module Placeholder View (AI Agents)
![AEGIS Planned Module](assets/images/planned_module_preview.png)

---

## Project Structure

```text
AEGIS/
├── app/
│   ├── main.py                  # Qt application bootstrap and dark theme setup
│   ├── config/                  # Pydantic settings and redacted rotating logger
│   ├── core/                    # Path resolution, exceptions, lifecycle bootstrap
│   ├── database/                # SQLite DatabaseManager and SQLAlchemy ORM models
│   ├── services/                # SystemStatusService & module metadata registry
│   └── ui/                      # PySide6 MainWindow, components, pages, dialogs, themes
├── assets/                      # Icons and UI preview screenshots
├── docs/                        # Architecture, decisions, dev guide, phase/project logs
├── logs/                        # Local rotating log output (.gitignored except .gitkeep)
├── scripts/                     # Utility scripts directory
├── tests/                       # Pytest unit and UI integration test suite
├── .env.example                 # Safe environment variable template
├── pyproject.toml               # Ruff and Pytest project configuration
├── requirements.txt             # Pinned Phase 1 dependency lock list
└── run.py                       # Root launcher script
```

---

## Project Status

- **Active Phase:** Phase 1 Complete (`v0.1.0`)
- **Repository:** [https://github.com/PratyushRaj03/AEGIS](https://github.com/PratyushRaj03/AEGIS)
- **Next Step:** Phase 2 — Authorized Network Telemetry & PyQtGraph Visualization Pipeline (awaiting authorization).
