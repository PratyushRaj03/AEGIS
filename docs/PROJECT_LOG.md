# AEGIS Project Log

Chronological engineering log of implemented features, modifications, and bug fixes across all phases.

---

## 2026-12-16 — UI Milestone 2: SOC Operations Center Upgrade (`feat/ios-inspired-ui-redesign`)

### Features, Security Hardening & Verification
1. **Threat Detection & Threat Intelligence Workstations (`threat_detection_page.py`, `threat_intel_service.py`, `threat_intelligence_page.py`, `database.py`, `ml_service.py`)**
   - Activated `Threat Detection` with real `FlowPrediction` + `NetworkFlow` exploration, PyQtGraph analytics, strict probability-vs-outlier score separation, canonical feature driver breakdown, safe CSV/JSON export, SHA-256 verification, and Investigation/Incident handoffs.
   - Activated `Threat Intelligence` with validated local IOC catalog CRUD/import, RFC1918 private-IP egress suppression before external HTTP requests, background `ThreatIntelEnrichmentWorker` lookups, and direct Agent/Investigation/Incident handoffs.
2. **Workstation Operational Upgrades (`investigation_lab_page.py`, `incident_reports_page.py`, `command_center.py`, `system_status.py`, `metric_card.py`)**
   - Completed all 6 LangGraph presets (adding `"custom"`), individual evidence inspection modals, side-by-side investigation comparison, confirmation/date filters and `Defensive Actions` tab on `IncidentReportsPage`, clickable KPI/table drill-downs and processing jobs telemetry on `CommandCenterPage`, and responsive narrow-viewport container sizing (`1280x720`–`1920x1080`).
3. **Real-Data & Automated Testing (`tests/test_soc_operations_upgrade.py`, `tests/test_application.py`)**
   - Added 4 end-to-end UI/security tests (`89` total passing tests, Ruff clean) and executed real CICIDS2017 training, cross-dataset evaluation (`Bot -> Wednesday DoS`, `Wednesday -> PortScan`), flow scoring, IOC enrichment, LangGraph investigation, `Confirmed` incident lifecycle, PDF/JSON export, and restart persistence.

---

## 2026-12-16 — UI Phase 1: Apple-Inspired Desktop UI Redesign (`feat/ios-inspired-ui-redesign`)

### Features & Visual Architecture Implemented
1. **Apple-Inspired Workstation Design System (`app/ui/themes/dark_theme.py`, `app/ui/components/`, `app/ui/resources/icons.py`, `app/main.py`)**
   - Introduced cohesive dark-glass surface palette, `build_dark_palette()`, `Segoe UI Variable` / `Inter 18pt` typography hierarchy, segmented pill tabs, rounded `PrimaryButton` / `SecondaryButton` / `ActionButton` / `DangerButton` hierarchy, specular-edge `MetricCard` and `SectionPanel` painting, `NotificationToast` HUD alerts, `chart_theme.style_plot_widget()`, and missing SVG icon aliases.
   - Updated `SidebarNav` and `TopHeader` to display live version, phase posture, and open-incident alert counts.
2. **Real Data-Backed Command Center & Page Harmonization (`command_center.py`, `system_status.py`, `database.py`, `app/ui/pages/*.py`)**
   - Added read-only `DatabaseManager.get_prediction_summary()` and expanded `SystemStatusSnapshot` with real network, ML model, prediction, agent, investigation, and incident summaries.
   - Redesigned `CommandCenterPage` into a clean Bento overview covering system health, threat monitoring, network activity, ML model runtime, AI agents, recent investigations, recent incidents, and activity timeline.
   - Harmonized spacing, buttons, segmented tab labels, charts, `SettingsPage`, and `AboutDialog` across all 10 desktop pages without altering ML logic, agent logic, orchestration, or SQLite schemas.
3. **Full Dataset Audit, Multi-Label Taxonomy & System Bug Fixes (`feature_pipeline.py`, `cross_dataset.py`, `trainer.py`, `inspector.py`, `normalizer.py`, `threat_detection_agent.py`)**
   - Inventoried all 8 CICIDS2017 CSV captures (`2,561,699` labeled rows across 15 unique classes + `288,602` empty trailing rows in WebAttacks) in `dataset/GeneratedLabelledFlows/TrafficLabelling/`.
   - Replaced the narrow 4-class cross-dataset map with canonical semantic normalization (`normalize_target_label`, `get_attack_family`, `DEFAULT_BINARY_MAPPING_SPEC`, `ATTACK_FAMILY_MAP`) resolving `DoS slowloris` and covering all CICIDS2017 & UNSW-NB15 classes (while still rejecting unrecognized classes loudly).
   - Enabled multiclass-to-binary probability projection (`sum(P(attack))`) in `evaluate_model_cross_dataset()`, aligned `retained_row_indices` timestamps in `trainer.py`, prioritized `cp1252` in `load_csv_dataframe()`, stopped `<MISSING>` labels from inflating `malicious_count` in `DatasetInspector`, stripped 100%-all-NaN trailing rows before imputation in `DatasetNormalizer`, and fixed a package-order circular import in `ThreatDetectionAgent`.
   - Added regression coverage in `tests/test_cross_dataset.py`, `tests/test_datasets.py`, and `tests/test_agents.py`.

---

## 2026-12-15 — Phase 7: Incident Investigation & Reporting (`feat/phase7-incident-reporting`)

### Features Implemented
1. **Incident Lifecycle, Evidence Registry & SQLite Schema `7.0.0-phase7` (`app/database/models/incident.py`, `app/incidents/schemas.py`, `app/services/incident_service.py`)**
   - Implemented `IncidentRecord`, `IncidentEvidenceRecord`, `IncidentNoteRecord`, `IncidentHistoryRecord`, and `IncidentReportRecord` with duplicate evidence origin guards, SHA-256 canonical evidence hashing, and crash recovery for interrupted report exports.
   - Built `IncidentService` enforcing `Suspected` initialization on automated investigation conversions, supporting manual case entry, multi-investigation linking, analyst notes/conclusions (`is_analyst_generated=True`), and full audit transitions.
2. **17-Section ReportLab PDF & JSON Reporting Engine (`app/reports/`, `app/services/report_service.py`, `app/workers/incident_workers.py`)**
   - Pinned `reportlab==5.1.3` (`pillow==13.0.0`), implemented paginated ReportLab PDF (`_NumberedCanvas` page numbers) and canonical UTF-8 JSON exports with all 17 structured sections, recursive secret redaction, `data/reports/` path containment, overwrite safety, content-digest deduplication, and `ReportExportWorker`.
3. **Desktop UI & Test Verification (`incident_reports_page.py`, `investigation_lab_page.py`, `main_window.py`, `tests/test_phase7_incidents_reporting.py`)**
   - Connected `InvestigationLabPage` incident handoff controls and replaced `Incident Reports` placeholder with `IncidentReportsPage`; added 5 comprehensive tests (`81` total passing tests, `ruff check .` clean, real CICIDS2017 PDF/JSON E2E verified).

### Merge & Synchronization (2026-12-15)
- **Phase 7 Integration Merge (`main` `1f51b0a3b6449a8e770572d3bd6b5dc1a4f4f691`):** Merged `feat/phase7-incident-reporting` (`62acfd8702d2effaf3181f0c33753da5013fe490`) into `main` via `--no-ff` with zero conflicts (preserving `feat/phase7-incident-reporting` locally and remotely), synchronized documentation, and re-ran full post-merge validation on final `main`.

---

## 2026-12-13 — Phase 6: ML and Multi-Agent Integration (`feat/phase6-ml-agent-integration`)

### Features Implemented
1. **ML Prediction Deduplication & Provenance (`app/services/ml_service.py`, `app/database/models/ml.py`, `app/database/database.py`)**
   - Added `experiment_id` and `evaluation_uid` columns onto `FlowPrediction` plus `ALTER TABLE` SQLite migration to `6.0.0-phase6`.
   - Implemented `get_predictions_for_model()` (`model_id`-scoped), `select_validated_model()` (enforcing SHA-256 + directory containment + `aegis.flow.v1`), and idempotent `evaluate_network_flows(..., force_re_evaluate=False)` reusing existing predictions cleanly.
2. **Explainable Threat Detection & Cross-Signal Correlation (`app/agents/threat_detection_agent.py`, `investigation_agent.py`, `incident_response_agent.py`)**
   - Surfaced per-flow feature drivers paired with normalized `aegis.flow.v1` values, threshold uncertainty / `IsolationForest` outlier disclaimers, multi-flow statistical co-occurrence clusters (`ml_attribute_cluster`), clean `0`-alert verdicts, and expanded `InvestigationAgent` entity correlation (`src_ip`, `dst_ip`, `flow_id`).
3. **Integrated LangGraph ML Node, Epistemic Separation & Investigation Lab UI (`app/orchestration/`, `orchestration_service.py`, `investigation_lab_page.py`)**
   - Inserted validated `ml_inference` stage ahead of `threat_detection` inside `StateGraph`, partitioned results into 5 explicit epistemic tiers, upgraded `InvestigationLabPage` with ML model selector + explanations + fact-vs-prediction explorer, updated `app_version="0.6.0"`, and verified real CICIDS2017 `aegis_flow_classifier v1` end-to-end execution.

### Audit Modifications & Fixes (2026-12-13)
- **Phase 6 Integration Merge (`main` `7fa2679d0296a13b6de17879f45ebaf691bd8249`):** Merged `feat/phase6-ml-agent-integration` (`0d18e74ffc7d9e00e27c977217d0c0ed15868eae`) into `main` via `--no-ff` with zero conflicts (preserving `feat/phase6-ml-agent-integration`), synchronized documentation & `origin/main`, and verified post-merge checks cleanly.
- **Phase 6 Independent Audit (`app/services/ml_service.py`, `app/orchestration/graph.py`, `app/services/orchestration_service.py`, `tests/test_phase6_integration.py`):** Aligned `flow_limit` across `ml_inference` and `ThreatDetectionAgent`, extracted shared `build_epistemic_and_confidence()` helper reconciling per-flow vs cluster vs filtered counts, corrected `verified_facts` `source_type` allowlist (`network_flow_group`, `system_log_group`, `log_temporal_cluster`, `local_threat_intel`, etc.) so predictions and unverified IOCs never leak into `verified_facts`, persisted partial epistemic/confidence structures on cancelled/timed-out runs, verified lossless migration on a copy of `data/aegis.db`, and added 2 audit regression tests (`76` total passing tests, `ruff check .` clean).

---

## 2026-12-13 — Phase 5: LangGraph Multi-Agent Orchestration & Investigation Lab

### Features Implemented
1. **LangGraph Orchestration Layer (`app/orchestration/`, `requirements.txt`)**
   - Installed `langgraph==1.3.3` and built `InvestigationOrchestrator` using `StateGraph(InvestigationState)` with conditional supervisor routing over all 6 Phase 4 defensive agents, adaptive bounded 2nd-pass IOC checking, loop/step/timeout/cancel guards, non-fatal agent failure isolation, and `originating_agent` provenance preservation.
2. **Persistence, Service, Worker & Investigation Lab UI (`investigation.py`, `orchestration_service.py`, `orchestration_workers.py`, `investigation_lab_page.py`)**
   - Upgraded SQLite schema to `5.0.0-phase5` (`investigations` table + crash recovery) and wired `OrchestrationService` into `ApplicationContext`.
   - Replaced placeholder `Investigation Lab` with `InvestigationLabPage` featuring workflow mode selection, live context readiness, `StateGraph` step timeline, filterable Correlated Findings, Traceable Evidence, Advisory Recommendations, and Investigation History (`66` passing tests, `ruff check .` clean).

### Modifications & Bug Fixes (2026-12-13)
- **Phase 5 Integration Merge (`main` `72220d9c95b405867c9d83b2fa3e83a879b891d3`):** Merged `feat/phase5-orchestration` (`351fa25009e222729a1e09b2697078e9a446e20a`) into `main` via `--no-ff` with zero conflicts (preserving `feat/phase5-orchestration`), verified `69` passing tests, clean `ruff check .`, schema `5.0.0-phase5`, `6` registered agents, `5/5` SHA-256 validated ML models, and `10/10` UI pages.
- **Phase 5 Final Engineering Audit (`app/orchestration/graph.py`, `schemas.py`, `orchestration_service.py`, `investigation_lab_page.py`):** Fixed custom prerequisite ordering so adaptive `threat_intelligence_pass2` triggers deterministically on newly uncovered IPs, combined upstream + correlated findings in `_finalize_node()`, preserved partial execution sequence/decisions on mid-graph cancel/timeout (`partial_state_sink`), enforced 100-indicator / 32 KB input caps + UI error capture, verified real `aegis_flow_classifier v2` end-to-end investigation execution, and added 3 regression tests (`69` passing tests, `ruff check .` clean).
- **Fast Cancellation Signal Race in Qt Worker Tests (`tests/test_agents_ui.py`, `tests/test_orchestration_ui.py`):** Connected `worker.finished` before `coord.start_worker()` and checked `thread.isFinished()` cleanly to eliminate fast-exit thread signal races during cancellation tests.

---

## 2026-12-13 — Phase 4: Individual Defensive AI Agents & Workbench

### Features Implemented
1. **Modular Defensive Agent Framework (`app/agents/`)**
   - Built `BaseSecurityAgent`, typed Pydantic contracts (`AgentInput`, `AgentFinding`, `EvidenceItem`, `AgentResult`, `AgentMetadata`), and optional stdlib `OllamaClient` (`check_health`, grounded `synthesize_analysis`, deterministic fallback).
   - Implemented 6 independent agents: `NetworkMonitoringAgent` (telemetry/flow heuristics), `ThreatDetectionAgent` (Phase 3 ML model validation, inference & explanation without retraining), `LogAnalysisAgent` (rotating log parsing, redaction, error burst & SQLite event correlation), `ThreatIntelligenceAgent` (offline JSON + opt-in keyless HTTP IOC adapters distinguishing verified vs RFC1918 vs unavailable indicators), `InvestigationAgent` (chronological traceable timeline across upstream runs), and `IncidentResponseAgent` (advisory-only prioritized defensive guidance).
2. **Persistence, Background Worker & Desktop Workbench (`agent.py`, `agent_service.py`, `agent_workers.py`, `ai_agents_page.py`)**
   - Upgraded SQLite schema to `4.0.0-phase4` (`AgentRunRecord` table `agent_runs`) and extended `recover_interrupted_runs()`.
   - Wired `AgentService` into `ApplicationContext`, `AgentExecutionWorker` into `WorkerCoordinator`, and built `AIAgentsPage` featuring roster, parameter editor, findings/evidence/reasoning/metrics inspectors, Ollama status probe, and Execution History tab (`57` tests passing, `ruff check .` clean).

### Modifications & Bug Fixes (2026-12-13)
- **Phase 4 Integration Merge (`main` `40de286`):** Merged `feat/phase4-ai-agents` (`464bfcf`) into `main` via `--no-ff` cleanly with 0 conflicts (preserving `feat/phase4-ai-agents`), verified `60 passed`, `ruff check .`, schema `4.0.0-phase4`, 6 agents, 5/5 SHA-256 model validation, and all 10 desktop UI pages.
- **Phase 4 Final Security, Reliability & UI Audit (`llm_client.py`, `threat_intel_agent.py`, `log_analysis_agent.py`, `base.py`, `agent_service.py`, `ai_agents_page.py`):** Added 1 MB HTTP response caps on `OllamaClient` and `OptionalHttpThreatIntelAdapter`, strict non-boolean `_parse_int_param`/`_parse_float_param` validators, `deque(maxlen=max_lines)` log streaming, recursive `redact_sensitive_text` on persisted `agent_runs.input_json`, per-`agent_id` concurrency lock, and 3 regression tests (`60` total passing tests, `ruff check .` clean).
- **Phase 3 Integration Merge (`main` `3e5fe64`):** Merged `feat/phase3-ml-detection` (`f16525d`) into `main` with `--no-ff`, verified `49 passed`, `ruff check .`, startup + 5/5 SHA-256 model validation, and pushed `origin/main`.
- **Flow Timestamp & MetricCard API Fixes (`network_monitoring_agent.py`, `ai_agents_page.py`):** Fixed `NetworkFlow.first_seen` epoch float formatting via `datetime.fromtimestamp(..., tz=UTC)` and aligned `AIAgentsPage` calls to `MetricCard.update_data()` and `StatusBadge.set_state()`.

---

## 2026-12-12 — Phase 3: Machine Learning Threat Detection

### Features Implemented
1. **ML Database & Registry Extensions (`app/database/models/ml.py`, `database.py`, `paths.py`)**
   - Upgraded `DatabaseManager` to `SCHEMA_VERSION = "3.0.0-phase3"` with `MLExperiment`, `TrainedModel`, and `FlowPrediction` ORM tables, automatic per-model versioning (`v1`, `v2`, ...), active model toggling, and batch flow prediction persistence.
   - Added `data/models/` and `data/experiments/` to `AppPaths` and ignored model binaries in `.gitignore`.

2. **Schema-Aligned Preprocessing & Leakage Prevention (`app/ml/feature_pipeline.py`, `splitting.py`)**
   - Built `prepare_dataset_frame()` mapping `CICIDS2017`, `UNSW-NB15`, and generic CSVs into the 24 canonical `aegis.flow.v1` features while excluding labels, IPs, and file/row identifiers.
   - Built `LeakageSafeSplitter` enforcing pre-split feature deduplication, group-aware / time-ordered / stratified splitting, and cross-split feature-hash overlap auditing (`LeakageAuditReport`).
   - Built `build_sklearn_preprocessor()` fitting `SimpleImputer` / `OneHotEncoder` / optional `StandardScaler` exclusively on `X_train`.

3. **Supervised Classifiers, Anomaly Detection, Evaluation & Registry (`app/ml/trainer.py`, `evaluator.py`, `registry.py`)**
   - Implemented `RandomForestClassifier`, `ExtraTreesClassifier`, `HistGradientBoostingClassifier`, and `IsolationForest`.
   - Built `ModelEvaluator` computing separate Train/Val/Test metrics, confusion matrices, ROC/PR-AUC, validation-only binary threshold tuning, and feature importances, while strictly separating anomaly scores from attack probabilities.
   - Built `ModelRegistry` persisting `.joblib` artifacts + `.meta.json` manifests with SHA-256 verification.

4. **Background Workers, Model Laboratory & Network Monitor Integration (`app/services/ml_service.py`, `app/workers/ml_workers.py`, `app/ui/pages/model_laboratory_page.py`, `network_monitor_page.py`)**
   - Built `MLService` and `QThread` workers (`MLTrainingWorker`, `MLInferenceWorker`).
   - Built 4-tab `ModelLaboratoryPage` (`Model Overview`, `Training Workspace`, `Evaluation Workspace`, `Model Registry`) and wired `Evaluate Flows (ML)` into `NetworkMonitorPage`.

5. **Cross-Dataset Generalization & Distribution-Shift Audit (`app/ml/cross_dataset.py`, `app/database/models/ml.py`, `model_laboratory_page.py`)**
   - Added opt-in binary transfer mapping (`BENIGN -> BENIGN`, `Bot -> ATTACK`, `DDoS -> ATTACK`) in `feature_pipeline.py` while keeping `preserve` mode untouched for standard training.
   - Added `CrossDatasetEvaluation` SQLite persistence (`SCHEMA_VERSION = "3.1.0-phase3"`), `CrossDatasetEvaluationWorker`, and a `Cross-Dataset Audit` tab comparing in-domain held-out test metrics against unseen external captures with zero external refitting or threshold re-tuning.
   - Ran full cross-capture audit on CICIDS2017 Friday Morning (`191,033` rows) and Friday Afternoon DDoS (`225,745` rows), exposing strong distribution shifts (`+55.68%` attack prevalence shift, TCP `49.83%` -> `85.41%`, `KS > 0.40`) and `0.0` unseen-attack recall across disjoint attack families despite `0.9999` in-domain accuracy.

6. **Phase 3.5 Generalization Root-Cause Investigation & Benchmarking (`app/ml/generalization.py`, `splitting.py`, `trainer.py`, `model_laboratory_page.py`, `docs/ML_GENERALIZATION_REPORT.md`)**
   - Diagnosed `src_port`/`dst_port` shortcut dominance (`37.02%` Morning RF, `20.20%` Afternoon RF), probability ceiling mismatch (`max=0.2209` / `0.1187`), and stratified endpoint-pair leakage (`7,919` / `3,088` overlapping groups) + chronological Morning `0.0000` recall.
   - Added `port_agnostic_22` feature selection, train-only `RobustScaler`, timestamp-sorted `time_ordered` splitting, multi-strategy validation audits, and `Generalization Analysis` UI tab without mutating existing models.
   - Documented honest empirical results showing improved external ROC-AUC (`0.6054 -> 0.7563`/`0.7603` Dir A; `0.7309 -> 0.8237` Dir B) and modest recall gains (`0.0456` ExtraTrees / `0.1833` IsolationForest Dir A; `0.0178` ExtraTrees / `0.0224` IsolationForest Dir B) while confirming single-attack models still cannot substitute for multi-attack training corpora.

### Modifications & Bug Fixes (2026-12-12 — CICIDS2017 Sentinel Fix & Preprocessing Audit)
- **CICFlowMeter `-2000000.0` `packets_per_sec` Validation Error (`app/schemas/flow_schema.py`, `app/ml/feature_pipeline.py`):**
  - *Root Cause:* Real `Friday-WorkingHours-Morning.pcap_ISCX.csv` (191,033 rows) contained 9 negative-duration CICFlowMeter flows (`Flow Duration = -1` µs or `-12` µs), producing negative rate sentinels (`Flow Packets/s = -2000000.0` x8 and `-166666.6667` x1; `Flow Bytes/s = -12000000.0` x7 and `-1000000.0` x1), plus 122 zero-duration flows (`inf`/`NaN` rates) and 225 negative `Flow IAT Min` entries. `_safe_float()` passed finite negative values directly into `StandardFlowFeatures(ge=0.0)`, failing Pydantic validation.
  - *Fix:* Enforced non-negative sanitization (`_safe_non_negative_float`, `_safe_non_negative_int`, `_safe_port`) and explicit `None` (`NaN`) mapping for negative sentinels and undefined zero-duration rates (`duration_sec <= 0.0`) while keeping `StandardFlowFeatures` (`ge=0`) intact so missing/undefined values are imputed exclusively on `X_train`.
  - *Audit & UI:* Added `preprocessing_audit` reporting (`original_rows`, `rows_retained`, `rows_rejected`, per-feature missing/infinite/invalid counts, `zero_duration_flows`, `valid_label_count`, `class_distribution`, `final_feature_count=24`, `schema_version=aegis.flow.v1`), surfaced in `ModelLaboratoryPage`, and verified real training (`cicids2017_morning_rf v1`) + SHA-256 reload on `Friday-WorkingHours-Morning.pcap_ISCX.csv`.
- **Sequential QThread Shutdown Synchronization (`app/workers/ingestion_workers.py`, `tests/test_ml_ui.py`, `tests/test_network_ui.py`):**
  - *Issue:* Running `test_ml_training_worker_cancellation` followed by `test_network_monitor_ui_pcap_and_csv_import_workflow` triggered a Qt `Fatal Python error: Aborted` because `loop.exec()` exited on `worker.finished` before `QThread` finished unwinding in C++.
  - *Fix:* Synchronized cancellation tests on `thread.finished` and added `QCoreApplication.processEvents()` inside `WorkerCoordinator.shutdown()`. Verified all 31 tests pass cleanly in sequence.
- **Phase 3 Pre-Merge Security, Reliability & UI Audit (`app/ml/registry.py`, `app/core/paths.py`, `app/datasets/normalizer.py`, `app/database/database.py`, `app/core/application.py`):**
  - Enforced `require_sha256=True` + `allowed_dir` (`data/models/`) before `joblib.load()`, added `ensure_within_directory()` / `sanitize_filename_stem()`, neutralized spreadsheet formula prefixes across Pandas 3.1 `StringDtype`/`object` CSV exports, added startup `recover_interrupted_runs()` crash recovery, aligned stale `"Phase 1"` UI copy, and added 5 security/reliability regression tests (`49` total passing).
- **EmptyState Multi-Line Height (`app/ui/components/empty_state.py`):**
  - *Issue:* 4-line empty-state descriptions inside `ModelLaboratoryPage` clipped slightly at the bottom line.
  - *Fix:* Raised `desc_lbl.setMinimumHeight(68)`.

---

## 2026-12-11 — Phase 2: Telemetry Foundation, Dataset Acquisition & Network Traffic Analysis

### Features Implemented
1. **Database Schema Extensions (`app/database/models/telemetry.py`, `dataset.py`, `database.py`)**
   - Upgraded `DatabaseManager` to `SCHEMA_VERSION = "2.0.0-phase2"` with `_run_schema_upgrades()` and automatic `DatasetMetadata` catalog seeding for `CICIDS2017` and `UNSW-NB15`.
   - Added `ProcessingJob`, `NetworkCapture`, `NetworkFlow`, `FlowFeature`, `TelemetryEvent`, `DatasetMetadata`, and `DatasetImport` with indexed lookups and batched inserts (500-row chunks).

2. **Streaming PCAP Ingestion & Bidirectional Flow Extraction (`app/telemetry/`)**
   - Built `PcapIngestor` using Scapy's `PcapReader`/`PcapNgReader` to stream `.pcap` and `.pcapng` files incrementally after magic-byte validation.
   - Enforced header-only metadata extraction (payload bytes never collected or stored) and `CaptureAuthorizationPolicy` privacy guardrails.
   - Built `BidirectionalFlowExtractor` tracking forward/reverse packets & bytes, TCP flag distributions, Welford running packet-size and IAT stats, idle/active timeouts, `max_active_flows` eviction, and 1-second `TimeBucketMetric` aggregates.

3. **Dataset Framework & Standardized Schema (`app/datasets/`, `app/schemas/`)**
   - Built official catalog metadata and download instructions for `CICIDS2017` and `UNSW-NB15`.
   - Built `DatasetInspector` for chunked CSV loading, missing/`+/-inf` detection, duplicate counts, class imbalance ratio & minority-class flagging, numeric statistics, categorical distributions, and numeric correlations.
   - Built `DatasetNormalizer` writing normalized CSVs to `data/processed_datasets/` separately from `data/raw_datasets/`, logging every step without applying oversampling/undersampling.
   - Built `StandardFlowFeatures` (`aegis.flow.v1`) and adapters for `pcap_flow`, `cicids2017`, `unsw_nb15`, and `custom_csv`, strictly separating `ground_truth_label` from model input features.

4. **Background Workers & Desktop UI (`app/workers/`, `app/services/`, `app/ui/pages/`)**
   - Built `PcapImportWorker`, `DatasetImportWorker`, `WorkerCoordinator`, `TelemetryService`, and `DatasetService`.
   - Replaced the Network Monitor placeholder with `NetworkMonitorPage` featuring 6 overview cards, 4 `PyQtGraph` charts, Flow Explorer + Schema Inspector, Dataset Explorer, and Job History.
   - Upgraded `SystemLogsPage` with text search, timestamp prefix/preset filter, auto-refresh timer, and safe `Clear Display`.
   - Updated `CommandCenterPage` and `SystemStatusService` to surface real persisted packet/flow totals.

### Modifications & Bug Fixes
- **Cross-Thread QThread Cleanup Fix (`app/workers/ingestion_workers.py`, `app/ui/main_window.py`):**
  - *Issue:* Sequential `QThread` worker runs inside `QEventLoop` UI tests could stall when `WorkerCoordinator` was a plain Python class calling `thread.quit()` and removing pairs from a worker-thread closure.
  - *Fix:* Converted `WorkerCoordinator` to a `QObject` parented to `MainWindow`, wired `worker.finished -> thread.quit`, and executed list removal + `deleteLater()` on the main thread via `thread.finished`. Re-verified with `pytest` and live GUI smoke tests.
- **Network Monitor Card Header & Tab Mnemonic Polish (`app/ui/pages/network_monitor_page.py`):**
  - *Issue:* Live screenshot inspection showed slight right-edge text clipping on two overview card titles and an underscore mnemonic on `"Datasets & Import History"`.
  - *Fix:* Shortened titles to `"Total Packets"`, `"Total Flows"`, `"Total Bytes"` and renamed tab to `"Datasets / Import History"`.
- **Phase 2 Review, Security Audit & Safe Merge to `main` (`82897c7`):**
  - Reviewed all 9 feature commits (`5c77891`..`d265287`), verified public-repo security (no `.env`, secrets, real PCAPs, or private CSVs), confirmed pre- and post-merge `pytest` (`22 passed`) and `ruff check .` (`0` errors), merged `origin/feat/phase2-telemetry` into `main` via `--no-ff`, and pushed `main` to `origin` while keeping `feat/phase2-telemetry` intact.

---

## 2026-12-10 — Phase 1 Foundation
- Implemented repository baseline, Pydantic config, redacted rotating logger, SQLite metadata store, PySide6 dark shell, 10-module navigation, Phase 1 tests, and documentation.
