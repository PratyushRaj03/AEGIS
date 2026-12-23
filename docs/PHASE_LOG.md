# AEGIS Phase Log

Tracks phase completion status, verification results, commit history, and pending roadmap items.

---

## Phase 10.10: Windows Release Acceptance & Deployment Validation (`v0.10.0`)

- **Status:** **COMPLETE & MERGED TO `main` (`99cdd26065d67f40b88f5a6f77e6b327aa9028fa`)**
- **Completion Date:** 2026-12-23
- **Base Feature Branch:** `feat/phase10-windows-release-acceptance` (`4f2c7cc14e4b3fa66434204618ebce4b60e96a82`, preserved)
- **Summary:** Built and verified staged `AEGIS_Setup_0.10.0.exe` (`SHA-256: 6f2ab55a...`) & `AEGIS.exe` (`SHA-256: aaf205c4...`), passed isolated clean-environment lifecycle checks, verified `7 -> 9 -> 10` DB upgrade/recovery/restore, recorded performance benchmarks, passed integrated `main` regression suite (`125 passed`, `ruff`/`compileall`/`pip check` clean, `--self-check` exit `0`), and published `docs/PHASE10_WINDOWS_RELEASE_ACCEPTANCE.md` and `docs/RELEASE_NOTES_v0.10.0.md`.

---

## Phase 10: Autonomous SOC Intelligence, Live Telemetry, Risk & Case Automation

- **Status:** **COMPLETE & MERGED TO `main` (`182458b4f273f3ce7ccb0619c26c54633999aded`)**
- **Completion Date:** 2026-12-23
- **Source Branch:** `feat/phase10-autonomous-soc-intelligence` (`0cb820f16f4e8857dc9c31652128824b557885ef`, preserved)

### Workstreams Implemented & Verified
- **DB Schema v10 (`10.0.0-phase10`):** Added 9 Phase 10 tables plus additive `incident_evidence` review columns (`review_status`, `reviewer`) and non-destructive `rollback_phase10_schema()`.
- **Phase 10.1 & 10.2:** Built authorized live/replay monitor (`LiveMonitorSession`/`LiveMonitorService` with Npcap probe, strict BPF allowlist, bounded queue drops, pause/resume/stop) and 7 deterministic defensive detection rules (`DetectionRuleEngine`/`DetectionRulesService`) with versioning and dry-run replay.
- **Phase 10.3–10.6:** Implemented `RiskScoringEngine` (0–100 explainable risk strictly separated from severity/confidence/confirmation), `AssetInventoryService` (deduplication, RFC 1918 vs unknown classification, entity graph), `IncidentService` checklists/milestones/evidence review/case packages, and `MLService` full explainability + controlled curation export without auto-retraining.
- **Phase 10.7–10.9:** Upgraded Command Center PyQtGraph risk/category visualizations, Network Monitor Live Monitor tab, Threat Detection Explainability/Curation tab, Investigation Lab Asset Graph sync, and Incident Reports checklist/milestone/package controls; passed `122` tests (`tests/test_phase10.py`), `ruff check .`, `compileall`, `pip check`, and isolated `dist/staging_v0.10.0/AEGIS/AEGIS.exe --self-check`. See `docs/PHASE10_IMPLEMENTATION.md`.

---

## Phase 9: Advanced Threat Intelligence, Correlation, Evaluation & Analyst UX

- **Status:** **COMPLETE & MERGED TO `main` (`0c2afce197e0475e18b26df597b210d18a1b7c2a`)**
- **Completion Date:** 2026-12-23
- **Source Branch:** `feat/phase9-advanced-threat-intelligence` (`d28bb6ced489b690208ffed9a2c08a94267ed42d`, preserved)

### Workstreams Implemented & Verified
- **DB Schema v9 & Migration Safety:** Upgraded `SCHEMA_VERSION = "9.0.0-phase9"` with 6 Phase 9 tables, additive `trained_models` governance columns, pre-upgrade consistent SQLite snapshot backups (`data/backups/`), and verified `rollback_phase9_schema()` preserving all historical records.
- **Phase 9.1 (ML Evaluation, Calibration & Drift):** Evaluated all 7 real registered models against `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`225,745` rows) vs `Friday-WorkingHours-Morning` baseline (`overall_psi=0.7234`, `significant_drift`), demonstrating Platt calibration (`Brier`/`ECE`), `IsolationForest` uncalibrated safeguards, FP/FN analysis, analyst feedback, and promotion gating.
- **Phase 9.2 (Public Threat Intelligence):** Added zero-key `CISA KEV`, `URLhaus`, `ThreatFox`, and `Feodo Tracker` parsers with explicit opt-in HTTP download, offline snapshot import, multi-source deduplicated SQLite cache, freshness/TTL expiry, and offline `ThreatIntelligenceAgent` matching.
- **Phase 9.3 & 9.4 (Correlation & Shared Blackboard):** Built `CorrelationEngine` across flows/CSVs/logs/investigations/TI with causal disclaimers and hash provenance, and upgraded the 6 agents + LangGraph with `shared_blackboard`, contradiction checks (`contradiction_detected`), and evidence gaps without auto-confirmation.
- **Phase 9.5 & 9.6 (Liquid Glass UI & Validation):** Added `RelationshipGraphWidget`, Detection Feedback & Threshold Preview, Model Lab Benchmark/Calibration/Drift & Promotion, TI Public Feeds & Cache Search, Investigation Correlation Timeline & Graph, and Incident Relationships tab (`113` passing tests, `ruff check .` clean, `compileall` & `pip check` clean, standalone `AEGIS.exe --self-check` exit `0`).

---

## Phase 8.3 & 8.4: Standalone Windows Packaging & Final Release Validation

- **Status:** **COMPLETE ON FEATURE BRANCHES (`feat/phase8-windows-packaging` `4743b5f` & `feat/phase8-release-validation`)**
- **Completion Date:** 2026-12-23
- **Baseline:** Stacked on Phase 8.2 (`918db80`) -> `main` (`b497f19` with Phase 8.1 merged)

### Deliverables & Verification Summary
- Separated read-only PyInstaller bundle resources (`assets/`, `defaults/models/`) from per-user writable data (`%LOCALAPPDATA%\AEGIS\`) via `app/core/paths.py` and `app/config/settings.py` (`app_version="0.8.3"`).
- Added non-destructive first-launch seeding (`MLService.bootstrap_builtin_models()`) & startup integrity verification (`audit_persisted_models()`) for all 7 built-in validated models (`packaging/builtin_models_manifest.json`), plus `--diagnostic`, `--self-check`, `--version` CLI flags, `assets/icons/aegis.ico`, and crash-log error dialog (`app/main.py`).
- Built standalone `dist/AEGIS/AEGIS.exe` (`37,830,262` B, `SHA-256: 53ea57251c52091d815b61af610af61f64a28fce9b8bdf86e235fad0ff06473c`) and Inno Setup 6 per-user installer `dist/installer/AEGIS_Setup_0.8.3.exe` (`111,364,886` B, `SHA-256: 72bec4059bddbb77bf4f46a59027fd1c050bd4933637ac4df5a358dc77069522`).
- Verified clean-Windows installer lifecycle (`scripts/validate_installer_lifecycle.ps1` without `.venv`/repo on `PATH`: fresh install, `--self-check` `7/7` models/`6` agents/`10` pages, live GUI boot, upgrade preservation, uninstall user-data preservation, reinstall), real CICIDS2017/PCAP E2E orchestration + verified PDF/JSON export, `108` passing tests (`tests/test_phase8_packaging.py`), `ruff check .` clean, and published `WINDOWS_INSTALL_GUIDE.md`, `USER_GUIDE.md`, and `RELEASE_NOTES_v0.8.3.md`.

---

## Phase 8.2: Performance & Reliability Optimization

- **Status:** **COMPLETE ON FEATURE BRANCH (`feat/phase8-performance-optimization`)**
- **Completion Date:** 2026-12-23
- **Baseline `main`:** `b497f193de4df6c2e9b3795763b7e5c8fceb6d8e` (Phase 8.1 merged cleanly via `--no-ff`)

### Deliverables & Measured Improvements (`scripts/benchmark_phase8.py`)
- Profiled CSV ingestion, feature mapping (`cProfile`: 84% of ML preparation time in per-row Pydantic instantiation & uncached regex label cleanup), PCAP extraction/persistence, and repeated model loading.
- Vectorized `cicids2017`/`unsw_nb15` preprocessing (`prepare_dataset_frame`), memoized label taxonomy canonicalization, avoided per-flow Pydantic copies in `extract_features_from_network_flows()`, added SHA-256-verified LRU caching in `ModelRegistry`, added shallow column copies & NumPy outlier masks in `inspector.py`/`normalizer.py`, and created 6 SQLite query indexes without altering schema `7.0.0-phase7`.
- Observed before -> after: `ml_train_12k_sec` (`2.0024s` -> `1.0311s`), `model_load_5x_mean_ms` (`7.57 ms` -> `2.25 ms`), `inference_flows_per_sec` (`5,893.2/s` -> `7,324.0/s`), `investigation_sec` (`1.3030s` -> `1.1255s`), `csv_12k_peak_mb` (`27.91 MB` -> `26.07 MB`), and real 25k `Friday-WorkingHours-Morning` `prepare_dataset_frame` at `2.0452s` (`15.13 MB` traced peak).
- Added `tests/test_phase8_performance.py` (3 tests) bringing full suite to `105` tests passing cleanly.

---

## Phase 8.1: Security Audit & Production Hardening

- **Status:** **COMPLETE & MERGED TO `main`** (merge commit `b497f193de4df6c2e9b3795763b7e5c8fceb6d8e`; feature branch `feat/phase8-security-hardening` preserved at `3d3b4bac50b3a49c6f171dfcd3763a5260077dca`)
- **Completion Date:** 2026-12-16
- **Baseline `main`:** `3c3a7b788557b5baa6bae28bd6cfd3a1de694cc2` (`7.0.0-phase7`)

### Deliverables Completed
- Conducted comprehensive security & reliability audit across filesystem paths, ML model deserialization, SQLite persistence, PCAP/CSV inputs, LangGraph agents, Threat Intelligence adapters, secrets redaction, and PySide6 worker lifecycles.
- Implemented `app/core/security.py` (`RestrictedModelUnpickler`, URL/SSRF/redirect blocking, URL credential redaction, indicator query sanitization, `run_best_effort` cleanup helper).
- Hardened `ModelRegistry` (TOCTOU-free buffered SHA-256 verification + `RestrictedModelUnpickler` + estimator/threshold validation), `MLService` (DB-vs-bundle cross-check, path & overwrite guards, dtype-checked CSV export neutralization), `BidirectionalFlowExtractor` ($O(\log N)$ heap eviction + memory bounds), `PcapIngestor` (`2 GB`/`5M` packet bounds), and `load_csv_dataframe` (`1 GB` cap + binary NUL rejection).
- Strengthened `redact_sensitive_text()` / `redact_nested_value()` across logs, SQLite, Threat Intel, and `SettingsPage`; added external TI circuit breaker, finite float/strict bool parsing, `<untrusted_telemetry_evidence>` LLM framing, epistemic `system_log_line` tier fix, SQLite `busy_timeout`/`verify_integrity()`/downgrade rejection, and safe `WorkerCoordinator.shutdown()` orphan thread detachment.
- Added `tests/test_phase8_security_hardening.py` (9 security audit & reliability regression tests) and updated `README.md`, `CHANGELOG.md`, `docs/SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT_GUIDE.md`, and `docs/PROJECT_LOG.md`.

---

## UI Milestone: Liquid Glass Desktop Redesign

- **Status:** **COMPLETE & MERGED TO `main`** (merge commit `2bc4fe9f5eb6c20a847ca5018fce14ea47e0f299`; feature branch `feat/liquid-glass-ui-redesign` preserved at `d2751b2512fe93c09b9c802169351396464d469d`; legacy `feat/ios-inspired-ui-redesign` preserved at `f3627be53f861209ff1eb18bf03236e2670467a2`)
- **Completion Date:** 2026-12-16
- **Verification Summary:** `93 passed` (`pytest`), `All checks passed!` (`ruff check .`), `compileall` clean, `pip check` clean, live Windows desktop acceptance audit (`SCHEMA=7.0.0-phase7`, `6/6` agents, `7/7` SHA-256 validated ML models, `10/10` pages, Investigation -> Suspected Incident handoff + PDF/JSON export, `22` full-window screenshots at `1440x900` & `1280x720`).

### Deliverables Completed
- Audited `feat/ios-inspired-ui-redesign` (`f3627be`) vs `main` (`b63a6c7`) and selectively ported verified non-UI/ML/Threat-Intel foundations without altering SQLite schema `7.0.0-phase7`.
- Built the complete Liquid Glass design system (`GlassPanel`, `GlassButton`, `GlassIconButton`, `GlassSidebar`, `GlassCard`, `GlassInput`, `GlassSearchBar`, `GlassDialog`, `GlassTabBar`, `GlassBadge`, `GlassToggle`, `GlassTable`, `GlassNotification`, `apply_glass_tabs`, `style_plot_widget`, `apply_windows_dark_frame`).
- Upgraded `MainWindow` (`_LiquidGlassCanvas`, floating chrome, `AnimatedPageStack`), `AboutDialog`, `app/main.py`, and all 10 desktop pages including live `Threat Detection` and `Threat Intelligence` workbenches and a `SettingsPage` reduced-motion `GlassToggle`.
- Replaced CSS `:focus-visible` pseudo-states with Qt-native `:focus` rules and refactored compact 3x2 / wrapped header rows after visual inspection of native `1440x900` and `1280x720` screenshots.

---

## Phase 7: Incident Investigation & Reporting

- **Status:** **COMPLETE & MERGED TO `main`** (merge commit `1f51b0a3b6449a8e770572d3bd6b5dc1a4f4f691`; feature branch `feat/phase7-incident-reporting` preserved at `62acfd8702d2effaf3181f0c33753da5013fe490`)
- **Completion Date:** 2026-12-15
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (merged from `feat/phase7-incident-reporting` into `main` via `--no-ff`)

### Deliverables Completed
- Pinned `reportlab==5.1.3` (`pillow==13.0.0`) in `requirements.txt` and created `app/incidents/` + `app/reports/` packages alongside `AppPaths.reports_dir` (`data/reports/`).
- Upgraded SQLite schema safely to `SCHEMA_VERSION = "7.0.0-phase7"` adding `incidents`, `incident_evidence`, `incident_notes`, `incident_history`, and `incident_reports` plus interrupted report crash recovery (`recover_interrupted_runs()`).
- Implemented `IncidentService` (manual creation, investigation-to-incident conversion strictly starting as `Suspected`, multi-investigation linking, deduplicated evidence association with SHA-256 hashes, `is_analyst_generated` origin flags, notes & conclusions) and `ReportService` (17-section ReportLab PDF & JSON exports, path traversal blocking, secret redaction, content-digest deduplication, SHA-256 file verification).
- Connected `InvestigationLabPage` to incident conversion/linking and built `IncidentReportsPage` replacing the Phase 1–6 placeholder with searchable queue, lifecycle transitions, evidence/timeline/notes tabs, and background `ReportExportWorker` PDF/JSON generation.
- Added `tests/test_phase7_incidents_reporting.py` (5 comprehensive tests; `81` total passing tests, `ruff check .` clean) and verified real CICIDS2017 (`5 BENIGN + 5 DDoS`) -> LangGraph -> Incident `inc_d198ee5c4c9c` (`79` evidence records) -> PDF (`13,860 B`) & JSON (`118,559 B`) export end-to-end.
- **Architecture Decisions:** `ADR-022` (mandatory `Suspected` initial state on investigation conversion) and `ADR-023` (sandboxed `data/reports/` exports + canonical content-digest deduplication).
- **Known Limitations:** Live Ollama synthesis and live packet capture remain optional/disabled offline; `Threat Detection` and `Threat Intelligence` dedicated navigation pages remain architectural placeholders; exported report opening relies on local OS file paths inside `data/reports/` rather than an embedded PDF viewer widget.

---

## Phase 6: ML and Multi-Agent Integration

- **Status:** **COMPLETE & MERGED TO `main`** (merge commit `7fa2679d0296a13b6de17879f45ebaf691bd8249`; feature branch `feat/phase6-ml-agent-integration` preserved at `0d18e74ffc7d9e00e27c977217d0c0ed15868eae`)
- **Completion Date:** 2026-12-13
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (merged from `feat/phase6-ml-agent-integration` into `main` via `--no-ff`)

### Deliverables Completed
- Upgraded SQLite schema safely via `ALTER TABLE` to `SCHEMA_VERSION = "6.0.0-phase6"` adding `flow_predictions.experiment_id` + `evaluation_uid` provenance and `investigations` ML/epistemic fields (`model_id`, `model_name`, `model_version`, `evaluated_flow_count`, `suspicious_flow_count`, `prediction_summary_json`, `epistemic_sections_json`, `correlated_entities_json`, `confidence_assessment_json`) while preserving all Phase 1–5 data.
- Enhanced `MLService` (`select_validated_model`, `get_latest_predictions_for_model`, `evaluate_network_flows(..., force_re_evaluate=False)`) to prevent duplicate prediction rows across repeated evaluations and isolate predictions cleanly by `model_id`.
- Upgraded `ThreatDetectionAgent` and `InvestigationAgent` with canonical feature drivers, probability uncertainty / `IsolationForest` outlier disclaimers, statistical multi-flow co-occurrence correlation (`ml_attribute_cluster` without causal fabrication), clear 0-alert clean verdicts, and `src_ip`/`dst_ip`/`flow_id` entity correlation (`correlated_entities`).
- Integrated explicit `ml_inference -> threat_detection` routing into `InvestigationOrchestrator` (`StateGraph`) with 5-tier epistemic separation (`verified_facts`, `ml_predictions`, `agent_interpretations`, `threat_intelligence_matches`, `analyst_recommendations`) and partial cancel/timeout retention.
- Upgraded `InvestigationLabPage` with an ML Model Selector (`_model_combo` + validation status badge), `Re-run ML Inference` option, `ML Evidence & Explanations` tab (`_ml_summary_view` + `_entities_table`), and filterable `Fact vs Prediction Separation` explorer.
- Added `tests/test_phase6_integration.py` (7 total Phase 6 integration, audit accounting, migration, tamper, and UI tests; `76` total passing tests, `ruff check .` clean), verified migration preservation on a copy of `data/aegis.db` (`6.0.0-phase6`), verified real CICIDS2017 (`5 BENIGN + 5 DDoS`) + SHA-256 verified `aegis_flow_classifier v1` end-to-end execution, and verified `5/5` real local models SHA-256 checksum checks.
- **Final Audit Pass:** Reconciled `flow_limit` across `ml_inference` and `ThreatDetectionAgent`, fixed `verified_facts` `source_type` allowlist to match factual agent telemetry/log/TI identifiers strictly, added per-flow vs cluster vs filtered confidence accounting, and retained partial epistemic sections on cancelled/timed-out traces (`MERGE-READY` recommendation).
- **Architecture Decisions:** `ADR-020` (dedicated pre-agent `ml_inference` node & model-scoped deduplicated predictions) and `ADR-021` (5-tier epistemic separation of facts, predictions, interpretations, TI, and recommendations).
- **Known Limitations:** Live Ollama synthesis requires an optional local Ollama daemon (offline deterministic fallback remains default); headless Windows environment lacks a `libpcap` live-capture provider; `Threat Detection`, `Threat Intelligence`, and `Incident Reports` sidebar pages remain architectural placeholders; Phase 3.5 cross-capture domain shift limits unseen attack-family recall until corroborated by external intelligence/logs.

---

## Phase 5: LangGraph Multi-Agent Orchestration & Investigation Lab

- **Status:** **COMPLETE & MERGED TO `main`** (merge commit `72220d9c95b405867c9d83b2fa3e83a879b891d3`; feature branch `feat/phase5-orchestration` preserved at `351fa25009e222729a1e09b2697078e9a446e20a`)
- **Completion Date:** 2026-12-13
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (merged from `feat/phase5-orchestration` into `main` via `--no-ff`)

### Deliverables Completed
- Installed `langgraph==1.3.3` (`langchain-core==1.9.4`, `langgraph-checkpoint==4.3.2`) cleanly in `requirements.txt`
- Implemented `app/orchestration/` (`InvestigationState`, `InvestigationRequest`, `SupervisorDecision`, `ConsolidatedInvestigationResult`, compiled `StateGraph` supervisor + 6 agent wrappers + `finalize`)
- Upgraded SQLite to `SCHEMA_VERSION = "5.0.0-phase5"` with `InvestigationRecord` (`investigations` table) and crash recovery
- Implemented `OrchestrationService` (concurrency lock + redaction + audit persistence) & `OrchestrationWorker` (`QThread`)
- Upgraded `InvestigationLabPage` into a live LangGraph desktop workbench with timeline, findings, evidence provenance, recommendations, and history
- Added 6 orchestration & UI integration tests + 3 audit regression tests (`69` total passing tests, `ruff check .` clean), verified real CICIDS2017 CSV + validated `aegis_flow_classifier v2` end-to-end investigation workflow.
- **Architecture Decisions:** In-process LangGraph `StateGraph` orchestration inside `OrchestrationWorker` (`ADR-019`) avoids exposing an unnecessary localhost FastAPI HTTP service while preserving cancellation, bounded steps/timeouts, and single-active-investigation locking.
- **Known Limitations:** Live Ollama synthesis requires an optional local Ollama daemon (offline deterministic fallback verified via unreachable socket and `_FakeOllama`); headless Windows environment lacks a `libpcap` live-capture provider (`CaptureAuthorizationPolicy` enforces offline PCAP safety); `Threat Detection`, `Threat Intelligence`, and `Incident Reports` navigation pages remain architectural placeholders while Phase 6 remains unstarted.

---

## Phase 4: Individual Defensive AI Agents & AI Agents Workbench

- **Status:** **COMPLETE & MERGED TO `main`**
- **Merge Date:** 2026-12-13 (Source `feat/phase4-ai-agents` `464bfcf` -> `main` `--no-ff` merge commit `40de286`; feature branch preserved)
- **Completion Date:** 2026-12-13
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (merged into `main`)

### Deliverables Completed
- Core agent schemas, cancellation/error contract, and stdlib `OllamaClient` with automatic deterministic fallback (`app/agents/schemas.py`, `base.py`, `llm_client.py`)
- Six independent defensive AI agents: `NetworkMonitoringAgent`, `ThreatDetectionAgent`, `LogAnalysisAgent`, `ThreatIntelligenceAgent` (local JSON + opt-in HTTP adapters), `InvestigationAgent` (chronological cross-agent evidence timeline), and `IncidentResponseAgent` (advisory-only prioritized guidance)
- SQLite `SCHEMA_VERSION = "4.0.0-phase4"` (`AgentRunRecord` / `agent_runs` table + `recover_interrupted_runs()` crash recovery extension)
- `AgentService`, `AgentExecutionWorker` (`QThread`), and 2-tab `AIAgentsPage` workbench wired into `ApplicationContext` and `MainWindow`
- **Tests (`60` passing, `ruff check .` clean):** 8 initial Phase 4 unit/ML-integrity/fallback/cancellation/UI tests + 3 audit regression tests (bounded HTTP payloads, strict parameter typing, log streaming tail, secret redaction in `agent_runs`, duplicate-run guard, 6-agent `1080x680` responsive UI checks).

### Deferred to Phase 5 (Strict Scope Control)
- Multi-agent `LangGraph` orchestration graphs, internal `FastAPI` AI bridge, dedicated `Threat Detection`/`Investigation Lab` graph workspaces, and automated `Incident Reports` export.

---

## Phase 3: Machine Learning Threat Detection

- **Status:** **COMPLETE & MERGED TO `main`**
- **Merge Date:** 2026-12-13 (Source `feat/phase3-ml-detection` `f16525d` -> `main` `--no-ff` merge commit `3e5fe64`; feature branch preserved)
- **Completion Date:** 2026-12-12
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (branch `feat/phase3-ml-detection`)
- **Real CICIDS2017 Pipeline Fix & Validation (2026-12-12):**
  - Resolved CICFlowMeter negative sentinel (`Flow Duration = -1` -> `Flow Packets/s = -2000000.0`) and zero-duration `inf`/`NaN` validation failure without weakening `StandardFlowFeatures` validators (`app/schemas/flow_schema.py`, `app/ml/feature_pipeline.py`).
  - Verified full preprocessing audit (`original=191033`, `retained=191033`, `rejected=0`, `zero_duration_flows=122`, `missing bytes_per_sec=28`, `infinite packets_per_sec=122`, `infinite bytes_per_sec=94`, negative sentinels on `duration_sec`/`packets_per_sec`/`bytes_per_sec`/`iat_min`/`iat_max`/`iat_mean`) and trained CPU-friendly `cicids2017_morning_rf v1` (`RandomForestClassifier`, `n_estimators=40`, `max_depth=12`, `group_stratified` split, `cross_split_feature_overlap=0`) with held-out test metrics (`sample_count=37913`, `accuracy=0.9999`, `f1_weighted=0.9999`, `f1_macro=0.9965`, `roc_auc=0.9981`, `pr_auc=0.9894`, `val_threshold=0.425`) and SHA-256 model reload verification.
- **Cross-Dataset Generalization Audit (`BENIGN -> BENIGN, Bot -> ATTACK, DDoS -> ATTACK`, 2026-12-12):**
  - **Experiment A (`cross_eval_morning_binary_rf v1`, Morning `191,033` -> Afternoon DDoS `225,745`, threshold `0.425`):** In-domain test accuracy `0.9999`, macro F1 `0.9965` vs cross-dataset accuracy `0.432`, macro F1 `0.3017`, ROC-AUC `0.6054`, `BENIGN` FPR `0.002` (`191 FP`), `ATTACK` FNR `1.0` (`128,027 FN`, `0 TP`).
  - **Experiment B (`cross_eval_afternoon_binary_rf v1`, Afternoon DDoS `225,745` -> Morning `191,033`, threshold `0.375`):** In-domain test accuracy `0.9999`, macro F1 `0.9999` vs cross-dataset accuracy `0.9895` (skewed by `98.97%` BENIGN majority), macro F1 `0.4974`, ROC-AUC `0.7309`, PR-AUC `0.0395`, `BENIGN` FPR `0.0002` (`47 FP`), `ATTACK` FNR `1.0` (`1,966 FN`, `0 TP`).
  - Confirms single-attack supervised classifiers do not transfer blindly across unseen attack families (`Bot` vs `DDoS`) under severe prevalence and feature distribution shifts.
- **Phase 3.5 ML Generalization Investigation & Improvement (2026-12-12):**
  - Audited CICIDS2017 feature mapping (`docs/ML_GENERALIZATION_REPORT.md`), exposed `src_port`/`dst_port` dominance (`37.0%`/`20.2%` importance), probability distribution collapse (`BENIGN` vs `ATTACK`), and multi-strategy split discrepancies (`time_ordered` Morning attack recall `0.0000`).
  - Evaluated port-agnostic feature selection (`port_agnostic_22`), train-only `RobustScaler`, regularized `RandomForest`/`ExtraTrees`/`HistGradientBoosting`, and `BENIGN`-only `IsolationForest`; persisted report `#1` in SQLite `ml_generalization_reports` (`3.2.0-phase3.5`) and `Generalization Analysis` UI tab (`44 passed`, `ruff check .` clean).
- **Phase 3 Pre-Merge Security, Reliability & Release Audit (2026-12-13):**
  - Hardened `ModelRegistry.load_and_validate()` (`require_sha256=True` + `allowed_dir` containment before `joblib.load()`), dataset path confinement (`ensure_within_directory`), Pandas 3.1 CSV formula neutralization (`_neutralize_csv_formulas`), startup `recover_interrupted_runs()` recovery, and UI phase copy consistency; published [SECURITY.md](SECURITY.md) (`49 passed`, `ruff check .` clean).

### Deliverables Completed
- CPU-friendly ML stack (`scikit-learn==1.10.0`, `joblib==1.6.0`, `scipy==1.18.1`) pinned in `requirements.txt`
- SQLite schema `3.0.0-phase3` (`MLExperiment`, `TrainedModel`, `FlowPrediction`) and `data/models/` + `data/experiments/` paths
- Schema-aligned `aegis.flow.v1` feature pipeline with forbidden-column guards and train-only `ColumnTransformer`
- `LeakageSafeSplitter` (deduplication before split, group-aware/time-ordered/stratified split, cross-split hash audit)
- Supervised models (`RandomForest`, `ExtraTrees`, `HistGradientBoosting`) + `IsolationForest` anomaly detection
- Separate Train/Val/Test evaluation reports, confusion matrices, ROC/PR-AUC, validation-only threshold tuning, and feature importance
- SHA-256 + schema-validated `.joblib` `ModelRegistry`
- `MLService`, `MLTrainingWorker`, `MLInferenceWorker`, `ModelLaboratoryPage`, and `NetworkMonitorPage` flow evaluation integration

### Verification & Tests Executed
- `.\.venv\Scripts\ruff.exe check .` → **All checks passed!** (0 errors)
- `.\.venv\Scripts\pytest.exe` → **49 passed** (22 Phase 1–2 tests + 27 ML/Cross-Dataset/Generalization/Security/Migration/UI tests)
- Real CICIDS2017 Cross-Dataset & Phase 3.5 Audits (`data/aegis.db` `cross_dataset_evaluations` #1–#2 & `ml_generalization_reports` #1) + Real Startup Recovery Check: verified end-to-end metrics, confusion matrices, SQLite schema upgrades (`3.2.0-phase3.5`), and `ModelLaboratoryPage` UI rendering.

### Phase 3 Commit History (Branch `feat/phase3-ml-detection`)
| Hash | Commit Title |
| :--- | :--- |
| `4384354` | `chore: install scikit-learn and joblib for Phase 3 ML pipelines` |
| `8b24768` | `feat(db): extend SQLite schema for ML experiments, model registry, and predictions` |
| `e508d89` | `feat(ml): add network flow preprocessing pipeline and leakage-safe splitting` |
| `d8bfeb7` | `feat(ml): implement supervised classification, anomaly detection, evaluation, and registry` |
| `ef0bc26` | `feat(ml): add MLService, QThread ML workers, and ApplicationContext wiring` |
| `b045dcc` | `feat(ui): implement Model Laboratory workstation and Network Monitor ML inference` |
| `d2d413a` | `test(ml): add Phase 3 ML pipeline, worker, and Model Laboratory UI tests` |
| `4f978d5` | `fix(ui): expand EmptyState description height and update Phase 3 UI previews` |
| `bef632b` | `fix(ml): sanitize CICIDS2017 negative sentinels and add preprocessing audit` |
| `69542b0` | `docs: document CICIDS2017 preprocessing fix and real dataset verification` |

*(Final Phase 3 cross-dataset audit commit appended immediately after this log entry; see `git log`.)*

### Deferred to Future Phases (Strict Scope Control)
- **Phase 4:** `Investigation Lab` correlation and `Threat Intelligence` IOC lookups.
- **Phase 5:** `LangGraph`, `Ollama` local LLM integration, `FastAPI` AI bridge, and automated `Incident Reports`.

---

## Phase 2: Telemetry Foundation, Dataset Acquisition & Network Traffic Analysis

- **Status:** **COMPLETE & MERGED TO `main`**
- **Completion & Merge Date:** 2026-12-11
- **Source Branch:** `origin/feat/phase2-telemetry` (`d265287`, retained as backup)
- **Target Branch:** `main` (original `3eefe8f`, merge commit `82897c7`, 9 commits preserved)
- **Repository:** `https://github.com/PratyushRaj03/AEGIS`

### Deliverables Completed
- Phase 2 dependencies (`scapy==2.8.0`, `pandas==3.1.2`) pinned in `requirements.txt`
- SQLite schema upgrade (`2.0.0-phase2`) adding `ProcessingJob`, `NetworkCapture`, `NetworkFlow`, `FlowFeature`, `TelemetryEvent`, `DatasetMetadata`, and `DatasetImport`
- Streaming `.pcap`/`.pcapng` validator and header-only `PcapIngestor` + `CaptureAuthorizationPolicy`
- `BidirectionalFlowExtractor` with forward/reverse counters, TCP flags, Welford packet/IAT statistics, timeouts, and bounded active-flow table
- Cybersecurity dataset catalog (`CICIDS2017`, `UNSW-NB15`), `DatasetInspector` (imbalance/missing/duplicates/stats/correlations), and `DatasetNormalizer` (raw/processed isolation)
- Standardized `StandardFlowFeatures` (`aegis.flow.v1`) with strict label isolation
- `QObject`/`QThread` background workers (`PcapImportWorker`, `DatasetImportWorker`, `WorkerCoordinator`) + `TelemetryService` & `DatasetService`
- Operational `NetworkMonitorPage` (`PyQtGraph` charts, Flow Explorer, Dataset Explorer, Job History) and enhanced `SystemLogsPage`
- 12 new automated Phase 2 tests (22 total passing tests)

### Verification & Tests Executed
- **Pre-Merge Validation:** `.\.venv\Scripts\pytest.exe` → `22 passed in 3.30s`; `.\.venv\Scripts\ruff.exe check .` → `All checks passed!`; Startup smoke check → `PRE_MERGE_STARTUP_OK 0 10`
- **Post-Merge Validation:** `.\.venv\Scripts\pytest.exe` → `22 passed in 4.63s`; `.\.venv\Scripts\ruff.exe check .` → `All checks passed!`; Startup smoke check → `POST_MERGE_STARTUP_OK 0 network_monitor 10`
- **Security & Public Repo Review:** Passed — verified `.gitignore` and scanned all tracked files (`git ls-files` & `git grep`); zero `.env`, real secrets, credentials, real PCAPs, private CSVs, or local user paths committed.
- **GitHub Push Verification:** `git push origin main` succeeded (`3eefe8f..82897c7`) and `git ls-remote origin main` matched `82897c7b025eea9c43f729486a26b0b70953314c`.

### Phase 2 Commit History (Preserved on `main` via Merge `82897c7`)
| Hash | Commit Title |
| :--- | :--- |
| `5c77891` | `chore: install Scapy and Pandas for Phase 2 telemetry and datasets` |
| `c562ede` | `feat(db): extend SQLite models, schema upgrades, and flow feature schema` |
| `80b48b4` | `feat(telemetry): implement streaming PCAP ingestion and bidirectional flow extractor` |
| `b0266ae` | `feat(data): implement cybersecurity dataset inspection and normalization framework` |
| `6ad6149` | `feat(workers): add Qt background ingestion workers and telemetry/dataset services` |
| `07200f4` | `feat(ui): implement Network Monitor workstation and enhanced System Logs` |
| `0b2bdb0` | `test(telemetry): add PCAP, flow, dataset, worker, and UI integration tests` |
| `9fd1d9d` | `fix(ui): refine Network Monitor overview titles, tab label, and UI previews` |
| `d265287` | `docs: document Phase 2 telemetry, dataset framework, and schema architecture` |
| `82897c7` | `merge: integrate Phase 2 telemetry and dataset framework into main` |

### Known Limitations & Pending Future Work (Phase 3+ Unstarted)
- Offline PCAP analysis works without WinPcap/Npcap; live OS interface capture remains disabled pending driver/permission workflows.
- `load_csv_dataframe()` concatenates chunked CSVs in memory for whole-table duplicate/correlation inspection.
- **Phase 3 (Unstarted):** Custom ML anomaly detection & threat classification (`PyTorch`, `Scikit-learn`), model training, and `Model Laboratory`.
- **Phase 4 (Unstarted):** `Investigation Lab` correlation and `Threat Intelligence` IOC lookups.
- **Phase 5 (Unstarted):** `LangGraph`, `Ollama` local LLM integration, `FastAPI` AI bridge, and automated `Incident Reports`.

---

## Phase 1: Project Foundation, GitHub Initialization & Desktop Application Shell
- **Status:** **COMPLETE** (on `main`)
- **Completion Date:** 2026-12-10
- **Tests Executed:** `pytest` (10 passed), `ruff check .` (0 errors), live GUI smoke verification.
