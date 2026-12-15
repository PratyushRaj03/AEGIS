# Changelog

All notable changes to **AEGIS** are documented in this file.

## [0.7.2-ui2] - 2026-12-16 — UI Milestone 2: SOC Operations Center Upgrade (`feat/ios-inspired-ui-redesign`)

### Added & Changed
- **Full Threat Detection Workspace (`app/ui/pages/threat_detection_page.py`, `app/database/database.py`, `app/services/ml_service.py`):**
  - Replaced placeholder with an operational ML Detection Console backed by `DatabaseManager.query_flow_predictions()` and `get_detection_detail_bundle()` joining `FlowPrediction` and `NetworkFlow` records without altering SQLite schema `7.0.0-phase7`.
  - Implemented live detection KPIs, PyQtGraph class-distribution and evaluation-timeline charts, bounded paginated Explorer with IP/ID search, prediction class, model, protocol, suspicious-only, and date-range filters, formula-neutralized CSV/JSON export (`MLService.export_detections()`), score separation between supervised probabilities and `IsolationForest` outlier scores, canonical feature-driver comparison, flow metadata modal, background `MLInferenceWorker` scoring, SHA-256 integrity verification, Investigation Lab handoff, and `Suspected` incident creation/linking.
- **Full Threat Intelligence Workspace (`app/services/threat_intel_service.py`, `app/ui/pages/threat_intelligence_page.py`, `app/workers/agent_workers.py`):**
  - Built `ThreatIntelService` orchestrating validated IOC parsing (`ipv4`, `ipv6`, `cidr`, `domain`, `url`, `hash`), offline `local_indicators.json` CRUD and `.json`/`.csv` import, real `AgentRunRecord` activity tracking, and `ThreatIntelEnrichmentWorker` background enrichment reusing `ThreatIntelligenceAgent`.
  - Hardened `app/agents/threat_intel_agent.py` to check `_is_private_or_reserved_ip()` before optional HTTP external requests, sanitize external responses via `redact_sensitive_text()`, and block path separators/traversal in `_resolve_feed_path()`.
  - Added direct handoffs from Threat Intelligence to AI Agents, Investigation Lab, and Incident Reports.
- **Upgraded Investigation Lab, Incident Management & Command Center (`app/ui/pages/`, `app/services/system_status.py`, `app/ui/components/`):**
  - Enabled all 6 LangGraph presets (adding `"Custom Investigation"` with node checklist), individual `_EvidenceItemDialog` inspection, live step outcome counts, history search/status filters, side-by-side Investigation Comparison, and external prefill hooks in `InvestigationLabPage`.
  - Added `Critical Severity` KPI card, confirmation-state/date-range/clear filters, table sorting, and dedicated `Defensive Actions` tab in `IncidentReportsPage`.
  - Added clickable KPI drill-downs (`MetricCard.clicked`), `Recent Detections & Threat Intel` and `Severity Breakdown & Processing Jobs` operational panels, double-click case navigation in `CommandCenterPage`, and `Clear Filters` controls across `NetworkMonitorPage` and `SystemLogsPage`.
- **Verification & Bug Fixes:**
  - Resolved `AgentRunRecord` field mapping (`metrics_json`/`findings_json`/`evidence_json`), `IncidentEvidenceRecord` attribute alignment (`original_source_ref`/`payload_json`/`description`), `validate_registered_model()` `algorithm`/`sha256` keys, `evaluate_network_flows()` summary keys (`anomaly_detection` model type, `evaluated_count`), and `WorkerCoordinator.start_worker()`/`.request_cancel()` worker calls.
  - Verified full suite (`89 passed`, `ruff check .` clean, `python -m compileall` clean, `pip check` clean), real CICIDS2017 end-to-end workflows, restart persistence, and multi-resolution UI renders (`1920x1080`, `1440x900`, `1366x768`, `1280x720`).

## [0.7.1-ui1] - 2026-12-16 — UI Phase 1: Apple-Inspired Desktop UI Redesign (`feat/ios-inspired-ui-redesign`)

### Added & Changed
- **Apple-Inspired Workstation Design System (`app/ui/themes/dark_theme.py`, `app/main.py`, `app/ui/components/`):**
  - Replaced legacy sharp-edged palette styling with deep obsidian/charcoal backgrounds (`#090C10`), layered dark surfaces, restrained hairline borders, SF/Segoe UI Variable typography tokens, subtle Apple Blue (`#0A84FF`) / Cyan (`#38BDF8`) accents, full `build_dark_palette()` Fusion dark palette integration (eliminating light-grey widget leaks), unified button roles (`PrimaryButton`, `SecondaryButton`, `ActionButton`, `DangerButton`), and segmented pill `QTabBar` controls.
  - Upgraded shared components: `MetricCard` & `SectionPanel` (native specular top hairline highlight in `paintEvent`), `StatusBadge` capsule pills, `SidebarNav` dynamic version/phase footer + rounded capsule selection, `TopHeader` compact toolbar with live open-incident alerts badge, `NotificationToast` non-blocking HUD notification overlay, `style_plot_widget` PyQtGraph theme helper, and missing SVG icon aliases in `app/ui/resources/icons.py`.
- **Live Data-Backed Command Center Dashboard (`app/ui/pages/command_center.py`, `app/services/system_status.py`, `app/database/database.py`):**
  - Enriched `SystemStatusSnapshot` and read-only `DatabaseManager.get_prediction_summary()` with real SQLite network, ML model, prediction, agent, investigation, and incident counts without altering database schemas or fabricating metrics.
  - Redesigned `CommandCenterPage` with KPI cards, 3-column summary Bento cards (`Network Activity`, `Threat & ML Status`, `AI Agents & Graph`), live `Recent Investigations` and `Recent Incidents` case tables with quick module launchers, and real SQLite `Activity Timeline`.
- **Cross-Application Harmonization & Visual Verification (`app/ui/pages/*.py`, `app/ui/dialogs/about_dialog.py`, `tests/test_ui_redesign.py`):**
  - Harmonized margins, button hierarchy, segmented tabs (removing Windows `&` mnemonic underlines cleanly), and PyQtGraph palettes across all 10 pages, updated `SettingsPage` and `AboutDialog` copy, added `tests/test_ui_redesign.py`, and verified desktop rendering at `1440x900`.
- **Full Dataset Audit, Label Taxonomy & Bug Repairs (`app/ml/`, `app/datasets/`, `app/agents/`):**
  - Inventoried all 8 CICIDS2017 CSV captures (`~2.83M` populated flow rows across 15 unique labels plus `288,602` trailing blank rows in `Thursday-WorkingHours-Morning-WebAttacks`) inside `dataset/GeneratedLabelledFlows/TrafficLabelling/`.
  - Resolved `Unsupported class label 'DoS slowloris'` by implementing canonical semantic label normalization (`normalize_target_label`, `get_attack_family`, `DEFAULT_BINARY_MAPPING_SPEC`, `ATTACK_FAMILY_MAP`) supporting all CICIDS2017 (`BENIGN`, `Bot`, `DDoS`, `DoS slowloris`, `DoS Slowhttptest`, `DoS Hulk`, `DoS GoldenEye`, `Heartbleed`, `PortScan`, `FTP-Patator`, `SSH-Patator`, `Infiltration`, `Web Attack - Brute Force`, `Web Attack - XSS`, `Web Attack - Sql Injection`) and UNSW-NB15 classes while still rejecting genuinely unknown labels loudly (`ModelCompatibilityError`).
  - Extended `app/ml/cross_dataset.py` to project multi-class supervised models cleanly into `BENIGN` vs `ATTACK` (`sum(proba[:, attack_indices])`) and fixed `retained_row_indices` alignment for `time_ordered` timestamps in `trainer.py`.
  - Fixed Windows-1252 (`cp1252`) `\x96` decoding in `load_csv_dataframe()`, excluded `<MISSING>` labels from `malicious_count` in `DatasetInspector`, cleaned 100%-empty CSV rows before imputation in `DatasetNormalizer`, and resolved a package-order circular import in `app/agents/threat_detection_agent.py`.

## [0.7.0] - 2026-12-15 — Phase 7: Incident Investigation & Reporting (Merged to `main`)

### Merged & Verified
- Merged `feat/phase7-incident-reporting` (`62acfd8702d2effaf3181f0c33753da5013fe490`) into `main` via `--no-ff` merge commit `1f51b0a3b6449a8e770572d3bd6b5dc1a4f4f691` with zero conflicts; feature branch preserved on local and `origin`.
- Post-merge verification on `main`: `81 passed` (`pytest`), `All checks passed!` (`ruff check .`), SQLite schema `7.0.0-phase7` + lossless migration verified on `data/aegis.db` copy, `5/5` SHA-256 validated ML models, `6/6` agents loaded, `10/10` UI pages mounted, and real CICIDS2017 incident conversion + ReportLab PDF (`13,860 B`) & JSON (`118,559 B`) export verified cleanly.

### Added
- **Incident Lifecycle & Centralized Evidence Management (`app/database/models/incident.py`, `app/incidents/schemas.py`, `app/services/incident_service.py`):**
  - Implemented `IncidentRecord` (`incidents`), `IncidentEvidenceRecord` (`incident_evidence`), `IncidentNoteRecord` (`incident_notes`), `IncidentHistoryRecord` (`incident_history`), and `IncidentReportRecord` (`incident_reports`) on SQLite schema `7.0.0-phase7`.
  - Added `IncidentService` supporting manual incident creation, investigation-to-incident conversion (strictly initialized as `Suspected`, never auto-confirmed by ML predictions alone), linking multiple investigations per case with duplicate evidence prevention, SHA-256 evidence digests, analyst notes/conclusions (`is_analyst_generated=True`), and immutable audit history.
- **17-Section ReportLab PDF & JSON Reporting Engine (`app/reports/`, `app/services/report_service.py`, `app/workers/incident_workers.py`):**
  - Pinned `reportlab==5.1.3` (`pillow==13.0.0`) in `requirements.txt` and added `data/reports/` (`AppPaths.reports_dir`).
  - Built canonical 17-section report assembly (`report_builder.py`) keeping ML predictions, agent interpretations, TI matches, verified facts, analyst conclusions, and defensive recommendations explicitly separated, and redacting sensitive tokens prior to PDF/JSON rendering.
  - Enforced `ReportService` export containment inside `data/reports/`, path traversal rejection, content-digest duplicate reuse (`force_regenerate=False`), overwrite prevention, SHA-256 output hashing, cooperative `ReportExportWorker` cancellation, and interrupted report crash recovery.
- **Investigation Lab Handoff & Incident Reports Desktop UI (`app/ui/pages/incident_reports_page.py`, `investigation_lab_page.py`, `main_window.py`, `system_status.py`):**
  - Connected `InvestigationLabPage` directly to incident creation and linking controls.
  - Replaced placeholder `Incident Reports` with functional `IncidentReportsPage` featuring searchable/filterable incident queue, severity/status/confirmation controls, centralized evidence viewer by epistemic tier, timeline viewer, analyst notes tab, and asynchronous PDF/JSON export + history.
- **Comprehensive Tests (`tests/test_phase7_incidents_reporting.py`):** Added 5 Phase 7 unit, security, migration, PDF/JSON export, cancellation/recovery, and Qt UI integration tests (`81` passing tests, `ruff check .` clean, real CICIDS2017 E2E export verified).

## [0.6.0] - 2026-12-13 — Phase 6: ML and Multi-Agent Integration (Merged to `main`)

### Merged & Verified
- Merged `feat/phase6-ml-agent-integration` (`0d18e74ffc7d9e00e27c977217d0c0ed15868eae`) into `main` via `--no-ff` merge commit `7fa2679d0296a13b6de17879f45ebaf691bd8249` with zero conflicts; feature branch preserved on local and `origin`.
- Post-merge verification on `main`: `76 passed` (`pytest`), `All checks passed!` (`ruff check .`), SQLite schema `6.0.0-phase6`, `5/5` SHA-256 validated ML models, `6/6` agents registered, `10/10` UI pages loaded, lossless migration verified on `data/aegis.db` copy, and real CICIDS2017 (`5 BENIGN + 5 DDoS`) + `aegis_flow_classifier v1` end-to-end workflow verified cleanly.

### Added
- **Deduplicated ML Flow Inference & Experiment Provenance (`app/services/ml_service.py`, `app/database/models/ml.py`, `app/database/database.py`):**
  - Added `MLService.select_validated_model()` and `MLService.get_latest_predictions_for_model()` so per-model prediction queries never get shadowed across different trained models.
  - Added `force_re_evaluate=False` deduplication in `MLService.evaluate_network_flows()` (reusing existing validated `FlowPrediction` records per `(flow_id, model_id)` unless explicitly forced) while persisting `experiment_id` and `evaluation_uid` provenance on `flow_predictions`.
- **Upgraded Threat Detection & Investigation Agents (`app/agents/threat_detection_agent.py`, `app/agents/investigation_agent.py`, `app/agents/incident_response_agent.py`):**
  - Enhanced `ThreatDetectionAgent` with explicit feature-importance drivers, probability threshold margin / `IsolationForest` anomaly uncertainty analysis, explicit statistical multi-flow attribute clustering (`ml_attribute_cluster` without causal fabrication), clear clean-verdict reporting (`suspicious_flagged=0`), and strict separation of unverified model predictions from confirmed incidents (`is_verified_incident=False`).
  - Enhanced `InvestigationAgent` to correlate `src_ip`, `dst_ip`, `entity_ip`, and `flow_id` entities cleanly and expose structured `correlated_entities` alongside ordered evidence timelines.
- **Integrated LangGraph ML Pipeline & Epistemic Separation (`app/orchestration/graph.py`, `schemas.py`, `state.py`, `app/services/orchestration_service.py`):**
  - Added dedicated `ml_inference` stage ahead of `threat_detection` inside `StateGraph` (`full_investigation`, `ml_threat_audit`, and explicit `model_id` selection), persisting `model_id`, `model_name`, `model_version`, `evaluated_flow_count`, `suspicious_flow_count`, `prediction_summary`, `correlated_entities`, `confidence_assessment`, and 5-tier `epistemic_sections` (`verified_facts`, `ml_predictions`, `agent_interpretations`, `threat_intelligence_matches`, `analyst_recommendations`).
- **Database Migration & Investigation Lab UI Upgrade (`app/database/database.py`, `app/ui/pages/investigation_lab_page.py`, `app/ui/main_window.py`, `app/config/settings.py`):**
  - Safely migrated SQLite schema to `6.0.0-phase6` via `ALTER TABLE` helpers preserving all Phase 1–5 records.
  - Upgraded `InvestigationLabPage` with an active/registered `ML Model` selector (`_model_combo`), `Re-run ML Inference` toggle, `ML Evidence & Explanations` tab with correlated entities table, and interactive `Fact vs Prediction Separation` explorer.
- **Automated Integration, Migration & UI Tests (`tests/test_phase6_integration.py`):**
  - Added 5 Phase 6 tests verifying prediction deduplication, multi-model scoping, `IsolationForest` anomaly score isolation, multi-flow correlation, Phase 5->6 migration, tampered/cancelled ML retention, real CICIDS2017 + `aegis_flow_classifier v1` end-to-end execution, and desktop UI rendering.

### Audited & Fixed (`[0.6.0]` Final Independent Audit)
- **Flow Limit Alignment Across Inference & Detection (`app/services/ml_service.py`, `app/orchestration/graph.py`):** Added `flow_limit: int = 500` to `MLService.evaluate_network_flows()` and passed `request.flow_limit` from the `ml_inference` node so `ml_inference` and `ThreatDetectionAgent` score the exact same flow window.
- **Fact-vs-Prediction Source Type Accuracy & Partial Epistemic Persistence (`app/orchestration/graph.py`, `app/services/orchestration_service.py`):** Extracted `InvestigationOrchestrator.build_epistemic_and_confidence()`, reconciled `per_flow_suspicious_findings` / `ml_cluster_findings` / `filtered_below_min_confidence` counts, aligned `verified_facts` strictly with genuine factual agent `source_type` values (`ml_inference_batch`, `network_flow`, `network_flow_group`, `system_log_group`, `log_temporal_cluster`, `security_log_entry`, `local_threat_intel`, `external_threat_intel` — never `flow_prediction` or unverified checks), and retained partial epistemic/confidence structures on cancelled and timed-out investigations.
- **Audit Regression Coverage (`tests/test_phase6_integration.py`):** Added 2 regression tests (`test_audit_math_accounting_flow_limit_provenance_and_epistemic_boundaries`, `test_audit_tampered_active_model_blocked_cleanly_in_orchestration`) + verified migration preservation on a live copy of `data/aegis.db` (`76` total passing tests, `ruff check .` clean).

## [0.5.1] - 2026-12-13 — Phase 5 Final Audit & Merge into `main`

### Merged & Verified
- Merged `feat/phase5-orchestration` (`351fa25009e222729a1e09b2697078e9a446e20a`) into `main` via `--no-ff` merge commit `72220d9c95b405867c9d83b2fa3e83a879b891d3` with zero merge conflicts; feature branch preserved on local and `origin`.
- Post-merge verification on `main`: `69 passed` (`pytest`), `All checks passed!` (`ruff check .`), SQLite schema `5.0.0-phase5`, `6/6` defensive agents registered, `5/5` registered ML models SHA-256 validated, and `10/10` PySide6 desktop pages mounted cleanly.
- Architecture decision (`ADR-019`): in-process LangGraph `StateGraph` inside `OrchestrationWorker` with no external FastAPI daemon. Known limitations: offline test environment has no local Ollama daemon or `libpcap` live-capture provider; `Threat Detection`, `Threat Intelligence`, and `Incident Reports` sidebar pages remain architectural placeholders.

### Fixed & Hardened
- **Custom Prerequisite Order & Adaptive 2nd-Pass Routing (`app/orchestration/graph.py`):** Updated `_supervisor_node()` to evaluate collection nodes following `allowed` (`selected_agents`) order and pass `include_flow_endpoints=False` when targeting explicit or 2nd-pass indicators so `threat_intelligence_pass2` triggers deterministically whenever upstream nodes uncover new IPs.
- **Finding Retention & Partial-Trace Persistence (`app/orchestration/graph.py`, `app/services/orchestration_service.py`):** Preserved both correlated `InvestigationAgent` findings and upstream agent findings together in `_finalize_node()`, and added `partial_state_sink` synchronization so mid-graph cancellation or timeout retains executed steps, decisions, and evidence in SQLite.
- **Input Size & Validation Guards (`app/orchestration/schemas.py`, `app/ui/pages/investigation_lab_page.py`):** Bounded `indicators` (`<= 100` entries, `<= 255` chars), validated `agent_parameters` keys and `32 KB` JSON limit, handled Pydantic `ValidationError` cleanly inside `InvestigationLabPage._on_launch_clicked()`, and emitted `investigation_updated` on cancelled/failed worker completions.
- **Audit Regression Tests (`tests/test_orchestration.py`, `tests/test_orchestration_ui.py`):** Added 3 regression tests verifying real 2nd-pass IOC routing, mid-graph partial cancel trace retention, oversized input rejection, and clean UI error states (`69` passing tests, `ruff check .` clean).

## [0.5.0] - 2026-12-13 — Phase 5: LangGraph Multi-Agent Orchestration & Investigation Lab

### Added
- **LangGraph Dependencies (`requirements.txt`):** Pinned `langgraph==1.3.3` (`langchain-core==1.9.4`, `langgraph-checkpoint==4.3.2`) cleanly in the Python 3.13.7 `.venv`.
- **LangGraph Orchestration Layer (`app/orchestration/schemas.py`, `state.py`, `graph.py`):**
  - Built typed `InvestigationState` and compiled `StateGraph` (`InvestigationOrchestrator`) coordinating AEGIS's 6 existing Phase 4 agents through a conditional `supervisor` router (`full_investigation`, `network_triage`, `ml_threat_audit`, `log_audit`, `ioc_enrichment`, `custom`).
  - Enforced prerequisite-aware routing (cleanly skipping agents lacking telemetry flows or validated ML models while logging explicit `missing_evidence`), bounded single second-pass IOC enrichment for newly discovered IPs, non-fatal individual node error handling, strict `max_steps` loop prevention, `timeout_sec` enforcement, and `Event` cancellation.
- **Persistence, Service & Background Worker (`app/database/models/investigation.py`, `database.py`, `orchestration_service.py`, `orchestration_workers.py`):**
  - Upgraded SQLite schema to `5.0.0-phase5` (`InvestigationRecord` / `investigations` table + `recover_interrupted_runs()` crash recovery extension).
  - Implemented `OrchestrationService` with per-process concurrency locking (`_is_running`), recursive `redact_sensitive_text()` input redaction, `ProcessingJob` linking, and background `OrchestrationWorker` (`QThread`).
- **Investigation Lab Desktop UI (`app/ui/pages/investigation_lab_page.py`, `main_window.py`, `system_status.py`):**
  - Upgraded `Investigation Lab` from placeholder into an active dark workstation page featuring workflow launcher controls, live context readiness banner, `StateGraph` execution timeline + supervisor routing table, filterable Findings/Evidence Provenance/Advisory Recommendations sub-tabs, and persisted Investigation History.
- **Architectural Evaluation (No Unnecessary FastAPI Daemon):** Documented in `ARCHITECTURE.md` and `DECISIONS.md` (`ADR-019`) that LangGraph orchestration runs securely in-process without opening extra localhost HTTP sockets.
- **Tests (`tests/test_orchestration.py`, `tests/test_orchestration_ui.py`):** Added 6 unit, supervisor-routing, resilience, security, cancellation/timeout, concurrency, crash recovery, and UI integration tests (`66` total passing tests, `ruff check .` clean).

## [0.4.1] - 2026-12-13 — Phase 4 Merge & Final Engineering, Security & Reliability Audit

### Merged
- Merged `feat/phase4-ai-agents` (`464bfcf`) into `main` via `--no-ff` merge commit `40de286` on 2026-12-13 (preserving `feat/phase4-ai-agents`), verified `60 passed`, `ruff check .` clean, schema `4.0.0-phase4`, 6 active agents, 5/5 SHA-256 model validation, and 10 UI pages.

### Security & Reliability Hardening
- **Bounded HTTP Response Reads (`app/agents/llm_client.py`, `app/agents/threat_intel_agent.py`):** Capped Ollama and optional HTTP Threat Intelligence responses at `1 MB` (`1,048,576` bytes) before JSON parsing to prevent memory exhaustion, and validated `external_adapter_url` (`http`/`https`) + `local_feed_file` (`.json`) up front.
- **Strict Type Validation & Boolean Rejection (`app/agents/base.py` & all agents):** Added `_parse_int_param()` and `_parse_float_param()` rejecting `bool` coercion and invalid types explicitly with `AgentError`.
- **Bounded Streaming Log Tail (`app/agents/log_analysis_agent.py`):** Replaced full-file `.read_text().splitlines()` allocation with `collections.deque(..., maxlen=max_lines)` line streaming so memory scales with `max_lines` rather than total log size.
- **Secret Redaction & Duplicate Execution Guard (`app/services/agent_service.py`):** Recursively redacted persisted `AgentRunRecord.input_json` payloads via `redact_sensitive_text()` and added per-`agent_id` in-process concurrency locking (`_active_agents`) to prevent duplicate simultaneous runs of the same agent.
- **UI State Polishing (`app/ui/pages/ai_agents_page.py`):** Guarded roster signal recursion in `_select_agent()` (`blockSignals`) and displayed explicit empty-state messages in Findings/Evidence detail panes when 0 items match.
- **Regression Tests (`tests/test_agents.py`, `tests/test_agents_ui.py`):** Added 3 audit tests covering boolean coercion, URL/extension validation, HTTP payload size caps, persisted secret redaction, streaming tail memory bounds, duplicate-run locking, all 6 agent selections, and responsive `1080x680` layout (`60` passing tests, `ruff check .` clean).

## [0.4.0] - 2026-12-13 — Phase 4: Individual Defensive AI Agents & Workbench

### Merged Prior Release
- Merged `feat/phase3-ml-detection` (`f16525d`) into `main` via `--no-ff` merge commit `3e5fe64` (`49 passed`, `ruff check .` clean, startup & 5/5 SHA-256 model checks verified, pushed to `origin/main`).

### Added
- **Modular Agent Core & Optional Ollama Adapter (`app/agents/schemas.py`, `base.py`, `llm_client.py`):**
  - Defined strict Pydantic `AgentInput`, `AgentFinding`, `EvidenceItem`, `AgentResult`, and `AgentMetadata` contracts plus shared cancellation, parameter validation, and grounded Ollama synthesis (`OllamaClient`) with automatic deterministic fallback when Ollama is disabled or unreachable.
- **Six Independent Defensive Agents (`app/agents/`):**
  - `NetworkMonitoringAgent` (`network_monitoring_agent.py`): consumes SQLite flows & buckets to detect multi-port fan-out, high-byte transfers, high packet-rate bursts, asymmetric unidirectional floods, and 3-sigma volume spikes.
  - `ThreatDetectionAgent` (`threat_detection_agent.py`): validates registered Phase 3 ML models (SHA-256 + `aegis.flow.v1`) without retraining, explains flagged predictions via feature importances & flow metrics, and keeps anomaly scores separate from attack probabilities.
  - `LogAnalysisAgent` (`log_analysis_agent.py`): parses rotating application logs cleanly, redacts secret patterns, clusters `ERROR`/`WARNING` temporal bursts, flags security/integrity keywords, and correlates SQLite `SystemEventRecord`s.
  - `ThreatIntelligenceAgent` (`threat_intel_agent.py`): offline JSON IOC store (`data/threat_intel/local_indicators.json` with CIDR + path confinement) plus opt-in keyless HTTP adapter; distinguishes verified hits, RFC1918 private IPs, and unavailable external intelligence.
  - `InvestigationAgent` (`investigation_agent.py`): correlates persisted agent runs or explicit context findings into a chronological incident timeline with multi-agent entity linking and traceable `run_ref:evidence_id` links (zero LangGraph orchestration).
  - `IncidentResponseAgent` (`incident_response_agent.py`): synthesizes prioritized defensive guidance (`P1`–`P4`) strictly marked `ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED` with `auto_executed=False`.
- **Persistence, Service, Worker & AI Agents UI (`agent_runs`, `AgentService`, `AgentExecutionWorker`, `AIAgentsPage`):**
  - Extended SQLite schema (`SCHEMA_VERSION = "4.0.0-phase4"`) with `AgentRunRecord` (`agent_runs` table) and crash recovery for interrupted agent runs.
  - Built 2-tab `AIAgentsPage` workbench featuring 6-agent roster, live parameter JSON editor, background `QThread` execution & cancellation, Ollama connectivity probe, Findings/Evidence/Reasoning/Metrics inspectors, and Execution History audit trail.
- **Tests (`tests/test_agents.py`, `tests/test_agents_ui.py`):** Added 8 comprehensive unit, fallback, traceability, cancellation, and UI integration tests (`57` total passing tests, `ruff check .` clean).

## [0.3.6] - 2026-12-13 — Phase 3 Pre-Merge Security, Reliability & Release Audit

### Security & Reliability Hardening
- **Mandatory Artifact Integrity & Directory Containment (`app/ml/registry.py`, `app/core/paths.py`, `app/services/ml_service.py`, `app/services/dataset_service.py`):**
  - Enforced `expected_sha256` verification (`require_sha256=True`) and `allowed_dir` containment (`data/models/`) in `ModelRegistry.load_and_validate()` **before** `joblib.load()` deserialization, preventing unverified pickle execution or path escapes.
  - Added `sanitize_filename_stem()` and `ensure_within_directory()` for raw/processed dataset copies and stored CSV path resolution.
- **CSV Formula Injection Neutralization (`app/datasets/normalizer.py`):** Added `_neutralize_csv_formulas()` across `object` and Pandas 3.1 `StringDtype` columns when exporting normalized CSVs, prefixing non-numeric cells starting with `=`, `+`, `@`, `\t`, `\r`, or non-numeric `-` with `'`.
- **Crash-Safe Startup Recovery (`app/database/database.py`, `app/core/application.py`):** Added `DatabaseManager.recover_interrupted_runs()` inside `bootstrap_application()` to transition orphaned `"running"` `processing_jobs`, `ml_experiments`, and `cross_dataset_evaluations` rows cleanly to `"failed"` on restart.
- **UI Posture Alignment (`app/ui/main_window.py`, `module_placeholder.py`, `settings_page.py`, `command_center.py`, `system_status.py`):** Removed stale `"Phase 1"` status copy across notifications, placeholders, settings, and command center views, aligning `threat_detection` accurately with Phase 4.
- **Documentation & Tests (`docs/SECURITY.md`, `tests/test_security_reliability.py`):** Authored security architecture reference and added 5 regression tests covering unverified/out-of-dir/tampered `.joblib` rejection, formula neutralization, missing/corrupted CSV errors, Phase 1 -> `3.2.0-phase3.5` SQLite migration + crash recovery, and responsive 10-page UI rendering (`49` tests passing).

## [0.3.5] - 2026-12-12 — Phase 3.5: ML Generalization Investigation & Improvement

### Added
- **Port-Agnostic Feature Selection & Robust Scaling (`app/ml/feature_pipeline.py`, `app/ml/trainer.py`):** Added `PORT_AGNOSTIC_NUMERIC_FEATURES` / `PORT_AGNOSTIC_FEATURE_COLUMNS` (22 features excluding dataset-shortcut `src_port`/`dst_port`), `feature_set` (`all_24` vs `port_agnostic_22`), `scaler_type` (`none`, `standard`, `robust` via train-only `RobustScaler`), and regularization (`min_samples_leaf`, `l2_regularization`) in `TrainingConfig`.
- **Timestamp-Aware Chronological Splitting (`app/ml/splitting.py`, `app/ml/trainer.py`):** Updated `LeakageSafeSplitter.split()` to accept capture `Timestamp` series cleanly (outside `X`) and sort chronologically when `strategy="time_ordered"`.
- **Reproducible Generalization & Split Audit Engine (`app/ml/generalization.py`, `app/database/models/ml.py`, `app/database/database.py`, `app/services/ml_service.py`, `app/workers/ml_workers.py`):** Added `run_split_strategy_audit()`, `inspect_probability_and_feature_dominance()`, `run_generalization_benchmark_suite()`, `GeneralizationReportRecord` (`SCHEMA_VERSION = "3.2.0-phase3.5"`), and `GeneralizationAuditWorker`.
- **Model Laboratory Generalization Analysis Tab & Report (`app/ui/pages/model_laboratory_page.py`, `docs/ML_GENERALIZATION_REPORT.md`):** Added 6th tab (`Generalization Analysis`) comparing baseline vs updated candidates, split strategies, port-shortcut dominance & KS shifts, probability quantiles, and transparent empirical findings on CICIDS2017 Morning & Afternoon DDoS.
- **Tests (`tests/test_generalization.py`, `tests/test_ml_ui.py`):** Added 5 unit and UI tests verifying port-agnostic selection + `RobustScaler`, chronological sorting, split audits, dominance diagnostics, benchmark execution, and Qt UI integration (44 total passing tests).

## [0.3.2] - 2026-12-12 — Phase 3 Cross-Dataset Generalization Audit

### Added
- **Leakage-Free Cross-Dataset Evaluation Engine (`app/ml/cross_dataset.py`):** Implemented opt-in binary attack label mapping (`BENIGN -> BENIGN`, `Bot -> ATTACK`, `DDoS -> ATTACK`) without changing default multiclass/attack label preservation (`normalize_target_label`), frozen `preprocessor.transform()` scoring, preserved validation-tuned thresholds, `BENIGN` false positive rate & `ATTACK` false negative rate reporting, `scipy.stats.ks_2samp` + standardized mean-shift distribution analysis, cross-dataset feature-hash/endpoint overlap auditing, and explicit transfer limitations.
- **SQLite Persistence & Service/Worker Integration (`app/database/models/ml.py`, `app/database/database.py`, `app/services/ml_service.py`, `app/workers/ml_workers.py`):** Upgraded database schema (`SCHEMA_VERSION = "3.1.0-phase3"`) with `CrossDatasetEvaluation` (`cross_dataset_evaluations` table), `evaluate_model_across_datasets()`, `run_binary_cross_dataset_experiment()`, and background `CrossDatasetEvaluationWorker`.
- **Model Laboratory Cross-Dataset Audit Tab (`app/ui/pages/model_laboratory_page.py`):** Added 5th tab (`Cross-Dataset Audit`) displaying In-Domain vs Cross-Dataset comparison metrics, external confusion matrix, per-class breakdown, top feature distribution shifts, zero-leakage & preprocessing audits, and transfer limitations without overwriting existing models.
- **Tests (`tests/test_cross_dataset.py`, `tests/test_ml_ui.py`):** Added 6 new unit and UI tests verifying binary mapping, strict unsupported-class/schema/model validation, bidirectional generalization tests, frozen preprocessors, threshold preservation, missing-feature auditing, and background QThread execution (39 total tests passing).

### Fixed
- **Tracked ML ORM Models (`.gitignore`, `app/database/models/__init__.py`):** Anchored `/dataset/`, `/models/`, and `/experiments/` in `.gitignore` so `app/database/models/ml.py` is tracked in Git rather than ignored as a runtime `models/` folder.

## [0.3.1] - 2026-12-12 — Phase 3 Fix: CICIDS2017 Negative Sentinel Handling & Preprocessing Audit

### Fixed
- **CICIDS2017 Negative Sentinel & Undefined Rate Validation Error (`app/schemas/flow_schema.py`):** Replaced `_safe_float()`/`_safe_int()` in `StandardFlowFeatures` mapping with `classify_numeric_value()`, `_safe_non_negative_float()`, `_safe_non_negative_int()`, and `_safe_port()` so CICFlowMeter negative sentinels (`Flow Duration = -1`, `Flow Packets/s = -2000000.0`, `Flow Bytes/s = -12000000.0`, negative `Flow IAT`) and undefined rates on zero-duration flows map to `None` (`NaN`) without weakening `StandardFlowFeatures` (`ge=0`/`ge=0.0`) validators and without imputing outside `X_train`.
- **Protocol `0` Mapping (`app/schemas/flow_schema.py`):** Added `_PROTOCOL_MAP` entries `"0": "PROTO_0"` and `"58": "ICMPv6"` observed in CICIDS2017 CSVs.
- **Minority-Class Guard in `StratifiedGroupKFold` (`app/ml/splitting.py`):** Verified `train`, `val`, and `test` splits each contain all target classes before accepting `group_stratified`, falling back to `stratified` cleanly when minority endpoint cardinality is too small.

### Added
- **Structured Preprocessing Audit (`app/ml/feature_pipeline.py`, `app/database/database.py`, `app/services/ml_service.py`, `app/ui/pages/model_laboratory_page.py`):** Added per-feature counts of missing, `+/-inf`, negative sentinel, and invalid values, row rejection tracking with sample reasons, zero-duration flow counts, class distribution, valid label count, and canonical 24-feature `aegis.flow.v1` schema verification persisted in `MLExperiment.preprocessing_config_json` and rendered in the Model Laboratory Evaluation view.
- **Git Hygiene (`.gitignore`):** Ignored local `dataset/` directory containing downloaded raw archives.
- **Regression Tests & Real CICIDS2017 Verification (`tests/test_ml_pipeline.py`):** Added 2 regression tests covering normal `BENIGN`, `DDoS`, zero-duration `inf`, `NaN` rates, `-2000000.0` sentinels, missing features, and invalid labels (33 tests total), and validated end-to-end training/save/reload on `Friday-WorkingHours-Morning.pcap_ISCX.csv` (191,033 rows).

## [0.3.0] - 2026-12-12 — Phase 3: Machine Learning Threat Detection & Model Laboratory

### Added
- Installed `scikit-learn==1.10.0`, `joblib==1.6.0`, `scipy==1.18.1`, `narwhals==2.31.0`, `threadpoolctl==3.8.0`, and `cloudpickle==3.1.3`; updated `requirements.txt` and `.gitignore`.
- Extended `AppPaths` (`models_dir`, `experiments_dir`), domain exceptions (`MLError`, `ModelCompatibilityError`, `DataLeakageError`), and SQLite schema (`SCHEMA_VERSION = "3.0.0-phase3"`) with `MLExperiment`, `TrainedModel`, and `FlowPrediction`.
- Implemented `app/ml/feature_pipeline.py` aligning all ML features strictly to the 24 canonical fields of `aegis.flow.v1` (`StandardFlowFeatures`), rejecting target labels/IPs/identifiers (`assert_no_forbidden_features`), and fitting `ColumnTransformer` strictly on training splits.
- Implemented `app/ml/splitting.py` (`LeakageSafeSplitter`) with pre-split feature deduplication, group-aware/time-ordered/stratified splitting, and `LeakageAuditReport` cross-split overlap auditing.
- Implemented `app/ml/trainer.py` supporting `RandomForestClassifier`, `ExtraTreesClassifier`, `HistGradientBoostingClassifier`, and `IsolationForest` anomaly detection.
- Implemented `app/ml/evaluator.py` reporting train/validation/test accuracy, weighted precision/recall/F1, macro F1, per-class report, confusion matrix, ROC-AUC, PR-AUC, validation-only binary threshold tuning, feature importance, and non-probabilistic anomaly score summaries.
- Implemented `app/ml/registry.py` (`ModelRegistry`) saving versioned `.joblib` bundles + `.meta.json` manifests with SHA-256 integrity checks and `aegis.flow.v1` schema enforcement.
- Implemented `MLService`, `MLTrainingWorker`, `MLInferenceWorker`, `ModelLaboratoryPage` (Overview, Training Workspace, Evaluation Workspace, Model Registry), and `NetworkMonitorPage` ML Flow Evaluation integration.
- Added 9 ML unit tests (`tests/test_ml_pipeline.py`) and 2 ML UI/worker tests (`tests/test_ml_ui.py`), bringing total passing tests to 31.

## [0.2.0] - 2026-12-11 — Phase 2: Telemetry Foundation, Dataset Acquisition & Network Traffic Analysis

### Merged
- Merged `origin/feat/phase2-telemetry` (`d265287`) into `main` via `--no-ff` merge commit `82897c7` on 2026-12-11, preserving all 9 Phase 2 feature commits; verified `pytest` (`22 passed`), `ruff check .` (`All checks passed!`), startup smoke test, security audit, and `origin/main` push.

### Added
- Installed `scapy==2.8.0` and `pandas==3.1.2` (`python-dateutil==4.0.0`, `tzdata==2026.6`) and updated `requirements.txt`.
- Extended core paths (`raw_datasets_dir`, `processed_datasets_dir`, `captures_dir`) and added `TelemetryError`, `DatasetError`, and `WorkerCancelledError`.
- Extended SQLite schema (`SCHEMA_VERSION = "2.0.0-phase2"`) with `ProcessingJob`, `NetworkCapture`, `NetworkFlow`, `FlowFeature`, `TelemetryEvent`, `DatasetMetadata`, and `DatasetImport` models plus safe schema-upgrade checks and batched inserts (`BATCH_SIZE = 500`).
- Implemented `CaptureAuthorizationPolicy` enforcing offline-first PCAP priority and disallowing automatic background or promiscuous live capture.
- Implemented streaming `PcapIngestor` (`PcapReader`/`PcapNgReader`) with magic-header validation, malformed-packet resilience, SHA-256 hashing, progress callbacks, cancellation, and strict exclusion of packet payloads.
- Implemented `BidirectionalFlowExtractor` with canonical 5-tuple keys, forward/reverse counts & bytes, TCP flag counters, Welford packet-size and IAT statistics, idle/active timeouts, and bounded `max_active_flows`.
- Implemented cybersecurity dataset catalog (`CICIDS2017`, `UNSW-NB15`), `DatasetInspector` (missing, `+/-inf`, duplicates, class imbalance, correlations), and `DatasetNormalizer` keeping raw and processed CSVs strictly separated.
- Implemented `StandardFlowFeatures` (`aegis.flow.v1`) and mapping adapters separating raw features, normalized features, metadata, and ground-truth labels.
- Implemented `TelemetryService`, `DatasetService`, and `QThread`-based `PcapImportWorker`, `DatasetImportWorker`, and `WorkerCoordinator`.
- Implemented full `NetworkMonitorPage` with Traffic Overview cards, 4 `PyQtGraph` charts, searchable/sortable Flow Explorer with metadata inspector, PCAP/CSV background import controls, and Dataset/Job Explorer.
- Enhanced `SystemLogsPage` with search, timestamp prefix/preset filtering, level filter, auto-refresh toggle, and non-destructive `Clear Display`.
- Added 12 automated Phase 2 tests (22 total tests passing) and verified live GUI ingestion and charting.

## [0.1.0] - 2026-12-10 — Phase 1: Project Foundation & Desktop Shell

### Added
- Initialized Git repository on `main` and created public GitHub repository `PratyushRaj03/AEGIS`.
- Implemented Pydantic settings, rotating redacted logger, SQLite baseline (`AppMetadata`, `SystemEventRecord`), dark workstation QSS theme, `MainWindow` with 10-module navigation, and Phase 1 tests/docs.
