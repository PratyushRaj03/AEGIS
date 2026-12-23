# AEGIS Analyst User Guide (`v0.8.3`)

AEGIS is a defensive local-first cybersecurity investigation workstation designed to turn offline network telemetry, CSV datasets, SHA-256 verified ML predictions, local threat intelligence, and multi-agent LangGraph workflows into auditable incident reports.

---

## 1. First Launch & Built-In Models

On initial launch of the installed Windows application:
- AEGIS initializes its SQLite workstation database (`%LOCALAPPDATA%\AEGIS\data\aegis.db`, schema `7.0.0-phase7`).
- Seven pre-trained, SHA-256-verified ML models are seeded automatically from the read-only application bundle into `%LOCALAPPDATA%\AEGIS\data\models\`, with `aegis_flow_classifier v3` marked active.
- If a model file is moved, deleted, or modified outside AEGIS, startup integrity checks flag that model as `incompatible` without crashing the workstation.

---

## 2. Core Analyst Workflows

1. **Command Center:** View real-time database readiness, active model status, recent investigations, open incidents, and subsystem health indicators.
2. **Network Monitor:** Import user-authorized `.pcap` / `.pcapng` files (header-only parsing, zero packet payload persistence) or normalized CSV flow datasets (`CICIDS2017`, `UNSW-NB15`, or custom flow CSVs) and inspect bidirectional flows and protocol telemetry charts.
3. **Threat Detection:** Search and inspect persisted ML flow predictions, view model confidence or `IsolationForest` outlier scores with feature drivers, export sanitized CSV/JSON detection tables, or hand off detections directly into investigations or `Suspected` incidents.
4. **Model Laboratory:** Train reproducible CPU models (`RandomForest`, `ExtraTrees`, `HistGradientBoosting`, `IsolationForest`), verify `aegis.flow.v1` preprocessing audits, inspect cross-dataset generalization audits, and manage validated models.
5. **Threat Intelligence & AI Agents:** Query offline JSON indicator feeds (plus strictly opt-in public HTTP adapters disabled by default) and run any of the 6 specialized defensive agents independently (`Network Monitoring`, `Threat Detection`, `Log Analysis`, `Threat Intelligence`, `Investigation`, `Incident Response`).
6. **Investigation Lab:** Launch bounded LangGraph multi-agent investigations combining ML inference, network telemetry heuristics, rotating system logs, local IOCs, and advisory-only response planning. View strict separation between **Verified Facts**, **ML Predictions (`is_verified_incident=False`)**, **Agent Interpretations**, **Threat Intelligence**, and **Advisory Recommendations**.
7. **Incident Reports:** Convert investigations into trackable cases (always starting in `Suspected` confirmation state awaiting analyst review), attach manual evidence or analyst notes, manage lifecycle transitions (`New -> Investigating -> Contained -> Resolved -> Closed`), and export SHA-256 verified 17-section **PDF** and **JSON** incident reports into `%LOCALAPPDATA%\AEGIS\data\reports\`.

---

## 3. Troubleshooting & Startup Flags

| Flag | Purpose |
| :--- | :--- |
| `AEGIS.exe` | Launches the Liquid Glass desktop workstation normally |
| `AEGIS.exe --diagnostic` | Enables `DEBUG` logging and displays startup schema/log banner |
| `AEGIS.exe --self-check` | Runs headless DB, agent, module, and 7-model SHA-256 audit; saves `logs\self_check.json` |
| `AEGIS.exe --version` | Prints installed AEGIS application version and phase label |

Logs are written to `%LOCALAPPDATA%\AEGIS\logs\aegis.log` with automatic API-key, password, and token redaction.
