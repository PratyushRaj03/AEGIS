# AEGIS Project Log

Chronological engineering log of implemented features, modifications, and bug fixes across all phases.

---

## 2026-12-23 — Final Sequential Integration & `main` Merge (`v0.10.0`)

- Sequentially merged `feat/phase9-advanced-threat-intelligence` (`0c2afce197e0475e18b26df597b210d18a1b7c2a`), `feat/phase10-autonomous-soc-intelligence` (`182458b4f273f3ce7ccb0619c26c54633999aded`), and `feat/phase10-windows-release-acceptance` (`99cdd26065d67f40b88f5a6f77e6b327aa9028fa`) cleanly into `main` with full commit history preserved.
- Verified integrated `main` passes `125` pytest tests, `ruff check .`, `compileall`, `pip check`, frozen `--self-check` (`0.10.0` / `10.0.0-phase10`), and clean-environment Windows installer lifecycle validation (`dist/staging_v0.10.0/`) with zero GitHub Releases published yet.

---

## 2026-12-23 — Phase 10.10: Windows Release Acceptance & Deployment Validation (`feat/phase10-windows-release-acceptance`)

### Verification & Release Packaging Summary
- Parameterized `packaging/aegis_installer.iss`, `packaging/build_release.ps1`, and `scripts/validate_installer_lifecycle.ps1` to stage `v0.10.0` builds strictly in `dist/staging_v0.10.0/` while preserving `v0.8.3` & `v0.9.0` builds untouched.
- Built standalone `AEGIS.exe` (`38,018,516` B) & per-user `AEGIS_Setup_0.10.0.exe` (`111,553,595` B), generated `SHA256SUMS.txt`, and passed clean-environment installer lifecycle validation, `7 -> 9 -> 10` DB migration/recovery/restore acceptance tests (`tests/test_phase10_release_acceptance.py`), security/resource benchmarks, and `125` total passing tests.
- Published `docs/PHASE10_WINDOWS_RELEASE_ACCEPTANCE.md`, `docs/RELEASE_NOTES_v0.10.0.md`, updated `docs/WINDOWS_INSTALL_GUIDE.md`, and staged release notes/install guide alongside the `v0.10.0` installer bundle.

---

## 2026-12-23 — Phase 10: Complete Autonomous SOC Intelligence (`feat/phase10-autonomous-soc-intelligence`)

### Summary of Changes
1. **Database Schema `10.0.0-phase10` & Safe Rollback (`app/database/models/phase10.py`, `incident.py`, `database.py`, `settings.py`):**
   - Added ORM models for `LiveCaptureSessionRecord`, `DetectionRuleRecord`, `RuleMatchRecord`, `AssetEntityRecord`, `EntityRelationRecord`, `IncidentRiskAssessmentRecord`, `CaseChecklistItemRecord`, `CaseMilestoneRecord`, and `CuratedTrainingSampleRecord`; bumped `app_version="0.10.0"`, `SCHEMA_VERSION="10.0.0-phase10"`, and implemented `rollback_phase10_schema()`.
2. **Authorized Live Telemetry & Deterministic Rules (`app/telemetry/live_monitor.py`, `live_monitor_service.py`, `app/rules/engine.py`, `rules_service.py`):**
   - Implemented Npcap driver detection, strict BPF validation, explicit authorization & non-promiscuous policy checks, bounded queue backpressure drop counters, pause/resume/stop lifecycle, 7 built-in behavioral detection rules, custom rule versioning, and sample replay.
3. **Explainable Risk, Asset Inventory, Case Management & Curation (`app/risk/`, `risk_service.py`, `asset_service.py`, `incident_service.py`, `ml_service.py`):**
   - Added transparent 0–100 priority risk scoring separating `severity`/`ml_confidence`/`correlation_confidence`/`confirmation_state`, private/unknown endpoint inventory & entity graph construction, case checklists/milestones/evidence review/case packages, and full explainability + controlled curation CSV export.
4. **Liquid Glass SOC UI, Docs & Verification (`app/ui/`, `tests/test_phase10.py`, `docs/PHASE10_IMPLEMENTATION.md`):**
   - Integrated Phase 10 controls across Command Center, Network Monitor, Threat Detection, Investigation Lab, and Incident Reports (`122` passing pytest tests, `ruff`/`compileall`/`pip check` clean, staged `dist/staging_v0.10.0/` bundle verified).

---

## 2026-12-23 — Phase 9: Complete Advanced Threat Intelligence & Correlation (`feat/phase9-advanced-threat-intelligence`)

### Summary of Changes
1. **Database Schema `9.0.0-phase9` & Rollback (`app/database/models/phase9.py`, `database.py`, `settings.py`):**
   - Created `ModelEvaluationReportRecord`, `DetectionFeedbackRecord`, `ThreatIntelFeedRecord`, `ThreatIntelIOCRecord`, `CorrelationRunRecord`, and `CorrelationLinkRecord`; added pre-upgrade backup snapshots and `rollback_phase9_schema()`.
2. **ML Detection Quality, Calibration & Drift (`app/ml/advanced_evaluation.py`, `ml_service.py`, `ml_workers.py`):**
   - Implemented holdout Platt calibration (`Brier`, `ECE`), strict non-probabilistic `IsolationForest` score isolation, FP/FN error breakdown, KS/PSI drift detection, multi-model benchmark suite, analyst feedback CRUD, and `promote_model()` gate.
3. **Free Public TI Feeds & Cross-Source Correlation (`app/intel/feeds.py`, `app/correlation/engine.py`, `correlation_service.py`, `threat_intel_service.py`):**
   - Built hardened parsers for `CISA KEV`, `URLhaus`, `ThreatFox`, and `Feodo Tracker` with opt-in HTTP download, offline snapshot ingestion, deduplicated cache, TTL expiry, and sliding-window correlation rules with causal disclaimers.
4. **Agent Intelligence, Liquid Glass UI & Verification (`app/agents/`, `app/orchestration/`, `app/ui/`, `tests/test_phase9.py`):**
   - Wired `shared_blackboard` + contradiction/gap detection into LangGraph & existing 6 agents; added `RelationshipGraphWidget` and 5 upgraded workbench tabs/inspectors; verified `113` passing tests, real 7-model 225k-row CICIDS2017 benchmarks, `ruff`/`compileall`/`pip check`, and standalone compatibility.

---

## 2026-12-23 — Phase 8.3 & 8.4: Standalone Windows Packaging & Final Release Validation (`feat/phase8-windows-packaging` / `feat/phase8-release-validation`)

### Packaging, Installer & Clean-Environment Validation Results
1. **Runtime Separation & Built-In Model Seeding (`app/core/paths.py`, `settings.py`, `ml_service.py`, `application.py`):**
   - Implemented `is_frozen_bundle()`, `resolve_bundle_root()`, `resolve_user_data_root()` (`%LOCALAPPDATA%\AEGIS`), and `AppPaths` separation of read-only bundle defaults from per-user data/logs/config.
   - Implemented `MLService.bootstrap_builtin_models()` (seeding all 7 validated models via sanitized `packaging/builtin_models_manifest.json` without duplicating/overwriting existing user models or selections) and `audit_persisted_models()` (degrading cleanly on missing/tampered artifacts).
2. **Executable, Installer & Diagnostics (`app/main.py`, `main_window.py`, `packaging/`):**
   - Added `--diagnostic`, `--self-check` (`logs/self_check.json` + stdout JSON), `--version`, `assets/icons/aegis.ico`, `AppUserModelID`, and startup crash reporting (`startup_error.log` + `QMessageBox.critical`).
   - Built standalone `dist/AEGIS/AEGIS.exe` (`37.8 MB`, PyInstaller `6.22.3`) and `dist/installer/AEGIS_Setup_0.8.3.exe` (`111.4 MB`, Inno Setup `6.7.3` `PrivilegesRequired=lowest`) via `packaging/AEGIS.spec`, `packaging/aegis_installer.iss`, and `packaging/build_release.ps1` with `SHA256SUMS.txt`.
3. **Verification & Documentation (`tests/test_phase8_packaging.py`, `scripts/validate_installer_lifecycle.ps1`, `docs/`):**
   - Executed clean-Windows installer lifecycle suite (silent fresh install -> isolated `--self-check` -> GUI `--diagnostic` boot -> upgrade preserving DB & custom reports -> silent uninstall preserving `%LOCALAPPDATA%\AEGIS` -> reinstall -> clean uninstall), real CICIDS2017/PCAP E2E orchestration + SHA-256 PDF/JSON export, and `108` passing pytest tests with clean `ruff` / `compileall` / `pip check`.
   - Published `docs/WINDOWS_INSTALL_GUIDE.md`, `docs/USER_GUIDE.md`, and `docs/RELEASE_NOTES_v0.8.3.md`.

---

## 2026-12-23 — Phase 8.2: Performance & Reliability Optimization (`feat/phase8-performance-optimization`)

### Optimization & Benchmarking Results
- Profiled runtime hot paths using `cProfile`, `tracemalloc`, and reproducible harness `scripts/benchmark_phase8.py`.
- Implemented vectorized `cicids2017`/`unsw_nb15` feature mapping + `@lru_cache` label canonicalization (`app/ml/feature_pipeline.py`), verified SHA-256 LRU bundle cache (`app/ml/registry.py`), shallow column inspection (`app/datasets/inspector.py`), NumPy finite outlier & unique-value lookup normalization (`app/datasets/normalizer.py`), and 6 non-destructive SQLite indexes + single-query network overview aggregation (`app/database/database.py`).
- Measured speedups (before -> after on isolated 12k CSV / 3k PCAP workstation suite): ML 12k training (`2.0024s` -> `1.0311s`), 5x verified model loads (`7.57 ms` -> `2.25 ms`), flow inference throughput (`5,893.2` -> `7,324.0 flows/sec`), and investigation pipeline (`1.3030s` -> `1.1255s`), with `105` passing tests and zero data divergence verified by `tests/test_phase8_performance.py`.

---

## 2026-12-16 — Phase 8.1: Security Audit & Production Hardening (`feat/phase8-security-hardening`)

### Audit & Hardening Implemented
1. **Deserialization, Path Containment & ML Export Safety (`app/core/security.py`, `app/ml/registry.py`, `app/services/ml_service.py`):**
   - Eliminated SHA-256 TOCTOU window via single-read `<= 512 MB` in-memory hashing prior to deserialization, restricted pickle globals via `RestrictedModelUnpickler` using the exact `ALLOWED_PICKLE_GLOBALS` allowlist (`39` understood `sklearn`/`NumPy`/`joblib`/`builtins.slice` entries under a trusted-artifacts-only policy), validated estimator/preprocessor types, and cross-checked SQLite `TrainedModel` identity.
   - Blocked protected directories and unintended overwrites in `MLService.export_detections()`, extended `_neutralize_csv_formulas()` to CSV headers, bare `\t`/`\r`, non-finite `-inf`/`-nan`, and numeric-named string columns, and enforced directory containment in `ReportService.verify_report_file_sha256()`.
2. **SSRF, Prompt Framing, Secret Redaction & Agent Bounds (`app/config/logging_config.py`, `settings.py`, `app/agents/`, `app/orchestration/`):**
   - Blocked SSRF (`localhost`, `.local`/`.internal`, RFC1918/loopback/metadata `169.254.169.254`), HTTP 3xx redirects (`NoRedirectHandler`), embedded credentials, and `.format()` crashes across `OptionalHttpThreatIntelAdapter` and `AppSettings`.
   - Expanded secret redaction to JSON key/value pairs, URL userinfo, Base64 `Bearer`/`Basic`, `apikey`/`client_secret`, SQLite `ProcessingJob`/`AgentRunRecord`/`InvestigationRecord`/`SystemEventRecord`, and `SettingsPage`.
   - Added 3-failure external TI circuit breaker, batched $O(1)$ `import_local_file` disk writes, finite float / strict `"false"` bool parsing, `AgentInput` size limits, `<untrusted_telemetry_evidence>` LLM framing, and corrected `system_log_line` vs `external_threat_intel` epistemic classification.
3. **Database, Telemetry Bounds & Worker Resilience (`app/database/database.py`, `app/telemetry/`, `app/datasets/inspector.py`, `app/workers/ingestion_workers.py`):**
   - Replaced $O(N)$ active-flow eviction with $O(\log N)$ min-heap eviction and enforced completed-flow/bucket/PCAP/CSV safety limits plus binary NUL-byte CSV rejection.
   - Added SQLite `PRAGMA busy_timeout=15000`, `verify_integrity()` (`PRAGMA quick_check`), forward-only schema downgrade rejection, protected cleanup calls via `run_best_effort()`, and clean orphan thread detachment in `WorkerCoordinator.shutdown()`.

---

## 2026-12-16 — Liquid Glass Desktop UI Audit & Redesign (`feat/liquid-glass-ui-redesign`)

### Features & Improvements Implemented
1. **UI Branch Audit & Selective Backend Porting (`a4fd0df`):**
   - Audited all 8 commits and 52 changed files between `main` (`b63a6c7`) and `feat/ios-inspired-ui-redesign` (`f3627be`), confirming schema `7.0.0-phase7` compatibility and zero deleted modules.
   - Selectively ported verified ML label taxonomy (`cross_dataset.py`, `datasets/inspector.py`, `datasets/normalizer.py`), `ThreatIntelService`, `MLService` query/export helpers, `ThreatDetectionAgent` / `ThreatIntelligenceAgent` refinements, `ThreatIntelEnrichmentWorker`, `app/config/settings.py` (`reduced_motion`), and backend/SOC tests.
2. **Liquid Glass Design System & Workstation Shell (`609d03d`, `871c3be`):**
   - Built translucent Liquid Glass QSS tokens, native `QPainter` specular gradients, Windows 11 DWM dark titlebar attribute support (`apply_windows_dark_frame`), `prefers_reduced_motion`, and all 13 `Glass*` UI components.
   - Added `_LiquidGlassCanvas`, floating padded chrome, `AnimatedPageStack` fade transitions, `GlassNotification` toast wiring, and `GlassDialog`-based `AboutDialog`.
3. **Full 10-Page Redesign, Visual Audit & Verification (`a292470`, `46cfec0`):**
   - Upgraded all 10 desktop views (`Command Center`, `Network Monitor`, `Threat Detection`, `Investigation Lab`, `Threat Intelligence`, `AI Agents`, `Incident Reports`, `Model Laboratory`, `System Logs`, `Settings`) to the Liquid Glass design system.
   - Visually inspected native Windows screenshots across `1440x900` and `1280x720`; fixed Qt QSS `:focus-visible` false cyan outlines on unselected `QTabBar` tabs (`-> :focus`), converted 6-card KPI strips to balanced 3x2 grids on `Network Monitor` and `Incident Reports`, and split dense toolbars into two clean rows so buttons never clip on `1280x720` displays.

### Acceptance Audit & Merge (`main` `2bc4fe9f5eb6c20a847ca5018fce14ea47e0f299`)
- **Visual & Functional Polish (`d2751b2`):** Added top specular highlight rims and pressed states on `GlassButton`/`GlassIconButton`, enabled `TopHeader` subtitle wrapping and `open_incidents` alert sync on `navigate_to()`, fixed `AboutDialog` badge and `ThreatDetectionPage` tab clipping, widened `AIAgentsPage` roster columns, smoothed `GlassNotification` fade, and captured `22` verified screenshots.
- **Integration Merge (`2bc4fe9`):** Merged `feat/liquid-glass-ui-redesign` (`d2751b2`) into `main` via `--no-ff` while preserving `feat/liquid-glass-ui-redesign` and `feat/ios-inspired-ui-redesign`.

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
