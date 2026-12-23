# AEGIS v0.10.0 Release Notes (Phase 10 Windows Release Acceptance)

**Release Date:** 2026-12-23  
**Version:** `0.10.0` (`10.0.0-phase10` SQLite schema)  
**Target Platform:** Windows 10 / Windows 11 (x64 standalone PyInstaller bundle + Inno Setup 6 per-user installer)

---

## Highlights Since `v0.8.3`

### 1. Phase 9 — Advanced Threat Intelligence, Correlation & Detection Quality (`v0.9.0`, `d28bb6c`)
- **Advanced ML Evaluation (`app/ml/advanced_evaluation.py`):** Added stratified disjoint `30%/70%` holdout Platt calibration (`Brier` / `ECE`), FP/FN breakdowns, KS/PSI drift detection, explicit `IsolationForest` non-probabilistic score isolation, and analyst-gated production promotion (`promote_model()`).
- **Free Opt-In Public Threat Feeds (`app/intel/feeds.py`, `threat_intel_service.py`):** Added zero-API-key parsers for `CISA KEV`, `URLhaus`, `ThreatFox`, and `Feodo Tracker` behind explicit opt-in HTTP/TLS validation (`NoRedirectHandler`, SSRF fail-closed DNS checks, 15 MB / NUL caps, zero outbound telemetry upload) plus offline local snapshot imports.
- **Cross-Source Event Correlation & Shared Blackboard (`app/correlation/engine.py`, `app/orchestration/graph.py`):** Implemented sliding-window correlation across flows, CSVs, logs, investigations, and cached IOCs with non-causal disclaimers alongside LangGraph shared-blackboard deep isolation and contradiction/gap tracking.

### 2. Phase 10 — Autonomous SOC Intelligence (`v0.10.0`, `0cb820f`)
- **Authorized Live & Replay Telemetry (`app/telemetry/live_monitor.py`, `live_monitor_service.py`):** Enforces `ALLOW_AUTOMATIC_CAPTURE = False`, `ALLOW_DEFAULT_PROMISCUOUS = False`, strict BPF allowlist validation, bounded `queue.Queue` drop accounting, pause/resume/stop controls, honest Npcap driver probing, and controlled loopback/PCAP replay.
- **Deterministic Behavioral Rules (`app/rules/engine.py`, `rules_service.py`):** Seeded 7 defensive behavioral detection rules (`AEGIS-RULE-001`..`007`) with versioned custom edits, dry-run sample replay, local IOC hits, and mandatory non-causal caveats.
- **Explainable Risk, Asset Inventory, Case Automation & Curation (`app/risk/`, `asset_service.py`, `incident_service.py`, `ml_service.py`):** Added weighted 0–100 priority risk scoring separating `severity`, `ml_confidence`, `correlation_confidence`, and `confirmation_state`; RFC 1918 vs unattributed unknown entity inventory without invented ownership; case checklists, handoff milestones, evidence verification, and redacted SHA-256 case packages; plus complete prediction explainability and manual-approval dataset curation export without automatic retraining.
- **Liquid Glass SOC Workbenches (`app/ui/pages/`):** Enhanced Command Center (live KPIs + PyQtGraph Risk Trajectory & ML Category charts), Network Monitor (`Live Telemetry Monitor` tab), Threat Detection (`Evaluate Rules` + `Explainability · Curation` tab), Investigation Lab (Asset Graph sync), and Incident Reports (Risk badge, checklists, milestones, case packages).

---

## Verified Staged `v0.10.0` Artifacts (`dist/staging_v0.10.0/`)

| Artifact | Size (Bytes) | SHA-256 | Authenticode Status |
| :--- | ---: | :--- | :--- |
| `dist/staging_v0.10.0/AEGIS/AEGIS.exe` | `38,018,516` | `aaf205c44410873f889cf51de8b15905ce66b878cbb22706c30b0cb3445de23f` | **Unsigned** (`NotSigned`) |
| `dist/staging_v0.10.0/installer/AEGIS_Setup_0.10.0.exe` | `111,553,595` | `6f2ab55a9e25a507012460d89578c2cb1da112dc3ee2a9015ccb1f4d3fa8900b` | **Unsigned** (`NotSigned`) |

> **SmartScreen Notice:** Neither binary carries a commercial Authenticode signature. Windows Defender SmartScreen may display an *"Unknown publisher"* warning until signed with an organizational code-signing certificate. Always verify `SHA256SUMS.txt` before execution.

---

## Known Limitations

- **Live Wire Packet Capture Requires Npcap:** On Windows hosts without Npcap installed (`wpcap.dll` unavailable), `npcap_live` sniffing raises an explicit policy/driver notice while controlled PCAP/loopback replay and offline `.pcap`/`.pcapng`/`.csv` workflows operate normally.
- **Clean Virtual Machine Hardware:** Automated clean-environment testing verified complete process/PATH/`PYTHONPATH`/`.venv` isolation on Windows 11 Build `26300`; separate clean bare-metal/VM machine testing remains `NOT VERIFIED`.
- **Live Internet TI Feeds:** Public feed downloads are disabled by default and unverified against live external endpoints offline; local feed snapshot ingestion and URL/TLS/SSRF protections are fully verified.
- **Local Storage Security:** `data/aegis.db` (SQLite) and exported files depend on Windows user-profile NTFS ACLs rather than application-level SQLCipher disk encryption.
