# AEGIS Analyst User Guide (`v0.9.0`)

AEGIS is a defensive local-first cybersecurity investigation workstation designed to turn offline network telemetry, CSV datasets, SHA-256 verified ML predictions, local threat intelligence, cross-source event correlation, and multi-agent LangGraph workflows into auditable incident reports.

---

## 1. First Launch & Built-In Models

On initial launch of the installed Windows application:
- AEGIS initializes its SQLite workstation database (`%LOCALAPPDATA%\AEGIS\data\aegis.db`, schema `9.0.0-phase9`, upgrading older `7.0.0-phase7` databases automatically with a pre-upgrade snapshot backup).
- Seven pre-trained, SHA-256-verified ML models are seeded automatically from the read-only application bundle into `%LOCALAPPDATA%\AEGIS\data\models\`, with `aegis_flow_classifier v3` marked active.
- If a model file is moved, deleted, or modified outside AEGIS, startup integrity checks flag that model as `incompatible` without crashing the workstation.

---

## 2. Core Analyst Workflows

1. **Command Center:** View real-time database readiness, active model status, recent investigations, open incidents, and subsystem health indicators.
2. **Network Monitor:** Import user-authorized `.pcap` / `.pcapng` files (header-only parsing, zero packet payload persistence) or normalized CSV flow datasets (`CICIDS2017`, `UNSW-NB15`, or custom flow CSVs) and inspect bidirectional flows and protocol telemetry charts.
3. **Threat Detection:** Search, sort, and filter persisted ML flow predictions, inspect raw vs threshold-based decisions, submit persistent **Analyst Feedback** (`True Positive`, `False Positive`, `False Negative`, `Verified Benign`), export sanitized CSV/JSON detection tables, or hand off detections into investigations or `Suspected` incidents.
4. **Model Laboratory:** Train CPU models, inspect preprocessing/leakage audits, run **Phase 9.1 Benchmarks, Platt Calibration (`Brier`/`ECE`) & KS/PSI Feature Drift Audits**, and explicitly **Promote to Production**.
5. **Threat Intelligence & AI Agents:** Query offline JSON catalogs + deduplicated public feed caches (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`, strictly opt-in HTTPS sync or local snapshot import) and run any of the 6 specialized defensive agents independently.
6. **Investigation Lab:** Launch bounded LangGraph multi-agent investigations sharing upstream context, contradictions, and information gaps via the shared blackboard, run standalone **Cross-Source Event Correlation**, explore the **Correlated Event Timeline** and interactive **Entity Relationship Graph**, and review evidence separated by epistemic tier.
7. **Incident Reports:** Convert investigations into trackable cases (always starting in `Suspected` confirmation state), inspect **Incident Relationships**, record notes/conclusions, and export SHA-256 verified 17-section **PDF** and **JSON** reports into `%LOCALAPPDATA%\AEGIS\data\reports\`.

---

## 3. Troubleshooting & Startup Flags

| Flag | Purpose |
| :--- | :--- |
| `AEGIS.exe` | Launches the Liquid Glass desktop workstation normally |
| `AEGIS.exe --diagnostic` | Enables `DEBUG` logging and displays startup schema/log banner |
| `AEGIS.exe --self-check` | Runs headless DB, agent, module, and 7-model SHA-256 audit; saves `logs\self_check.json` |
| `AEGIS.exe --version` | Prints installed AEGIS application version and phase label |

Logs are written to `%LOCALAPPDATA%\AEGIS\logs\aegis.log` with automatic API-key, password, and token redaction.
