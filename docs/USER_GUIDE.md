# AEGIS Analyst User Guide (`v0.10.0`)

AEGIS is a defensive local-first cybersecurity investigation workstation designed to turn live/replay or offline network telemetry, CSV datasets, deterministic behavioral rules, SHA-256 verified ML predictions, local threat intelligence, cross-source event correlation, and multi-agent LangGraph workflows into prioritized incidents and auditable case reports.

---

## 1. First Launch & Built-In Models

On initial launch of the installed Windows application:
- AEGIS initializes its SQLite workstation database (`%LOCALAPPDATA%\AEGIS\data\aegis.db`, schema `10.0.0-phase10`, upgrading older Phase 1–9 databases automatically with a pre-upgrade snapshot backup).
- Seven pre-trained, SHA-256-verified ML models are seeded automatically from the read-only application bundle into `%LOCALAPPDATA%\AEGIS\data\models\`, with `aegis_flow_classifier v3` marked active.
- If a model file is moved, deleted, or modified outside AEGIS, startup integrity checks flag that model as `incompatible` without crashing the workstation.

---

## 2. Core Analyst Workflows

1. **Command Center:** View real-time database readiness, live monitor/TI-feed/rule/asset/review-backlog counters, and PyQtGraph **Case Risk Score Trajectory** & **ML Detection Category Distribution** charts.
2. **Network Monitor:** Import user-authorized `.pcap` / `.pcapng` files (header-only parsing), normalize CSV flow datasets (`CICIDS2017`, `UNSW-NB15`, or custom flow CSVs), or use the **Live Telemetry Monitor** tab (with explicit operator authorization, Npcap status probe, safe BPF filter, pause/resume/stop, and controlled PCAP/loopback replay).
3. **Threat Detection:** Search, sort, and filter persisted ML flow predictions, trigger **Evaluate Rules** (`AEGIS-RULE-001`..`007`), inspect **Explainability · Curation** (model provenance, calibration/threshold decision, rule/IOC/feature context, non-causal caveat), submit feedback, and queue/export approved curation samples (manual training only).
4. **Model Laboratory:** Train CPU models, inspect preprocessing/leakage audits, run **Phase 9.1 Benchmarks, Platt Calibration (`Brier`/`ECE`) & KS/PSI Feature Drift Audits**, and explicitly **Promote to Production**.
5. **Threat Intelligence & AI Agents:** Query offline JSON catalogs + deduplicated public feed caches (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`, strictly opt-in HTTPS sync or local snapshot import) and run any of the 6 specialized defensive agents independently.
6. **Investigation Lab:** Launch bounded LangGraph multi-agent investigations sharing upstream context, contradictions, and information gaps via the shared blackboard, run **Cross-Source Event Correlation**, and **Sync Asset Graph** cleanly without fabricated host/ISP ownership.
7. **Incident Reports:** Convert investigations into `Suspected` cases, review explainable 0–100 priority risk scores (separate from severity & confirmation state), initialize triage **Checklists**, log **Handoff Milestones**, verify/dispute evidence items, export redacted JSON **Case Packages**, and generate SHA-256 verified 17-section **PDF** and **JSON** reports into `%LOCALAPPDATA%\AEGIS\data\reports\`.

---

## 3. Troubleshooting & Startup Flags

| Flag | Purpose |
| :--- | :--- |
| `AEGIS.exe` | Launches the Liquid Glass desktop workstation normally |
| `AEGIS.exe --diagnostic` | Enables `DEBUG` logging and displays startup schema/log banner |
| `AEGIS.exe --self-check` | Runs headless DB, agent, module, and 7-model SHA-256 audit; saves `logs\self_check.json` |
| `AEGIS.exe --version` | Prints installed AEGIS application version and phase label |

Logs are written to `%LOCALAPPDATA%\AEGIS\logs\aegis.log` with automatic API-key, password, and token redaction.

---

## 4. Npcap, Offline Limitations & Data Recovery

- **Npcap vs Offline Replay:** Real NIC sniffing (`npcap_live`) requires [Npcap](https://npcap.com/) installed on Windows. When Npcap is absent, AEGIS safely uses controlled PCAP/loopback replay (`pcap_replay`) and full offline CSV/PCAP/ML/agent analysis.
- **Offline Intelligence:** Public threat feeds (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`) operate only via explicit opt-in fetch or offline snapshot import (`local_indicators.json` / local JSON/CSV snapshots).
- **Backup & Restore:** Pre-upgrade snapshots are saved in `%LOCALAPPDATA%\AEGIS\data\backups\pre_upgrade_*.db`. To restore, close AEGIS, back up `aegis.db`, and copy the desired snapshot to `%LOCALAPPDATA%\AEGIS\data\aegis.db`.
- **SmartScreen Notice:** Unsigned `AEGIS_Setup_0.10.0.exe` / `AEGIS.exe` installers should always be verified via `Get-FileHash` against `SHA256SUMS.txt`. See [WINDOWS_INSTALL_GUIDE.md](WINDOWS_INSTALL_GUIDE.md).
