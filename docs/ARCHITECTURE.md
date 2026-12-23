# AEGIS System Architecture

## 1. Architectural Principles

AEGIS is a layered, local-first native desktop cybersecurity workstation designed to scale cleanly from Phase 1 shell foundations through Phase 2 telemetry/dataset pipelines into Phase 3–5 ML and multi-agent AI capabilities:

1. **Strict UI/Logic Separation:** `app/ui/` delegates ingestion, database persistence, and analysis to `app/services/` and `app/workers/`.
2. **Privacy & Provenance Guarantees:** PCAP ingestion extracts L3/L4 header metadata only (never storing payloads), live interface capture requires explicit non-promiscuous authorization, and UI telemetry cards distinguish `LIVE`/`IMPORTED` data from `DEMO`/`PLACEHOLDER` modules.
3. **Source-Independent Feature Standardization:** `StandardFlowFeatures` separates raw source fields, normalized numeric/categorical features, provenance metadata, and ground-truth labels so models never accidentally train on labels.
4. **Non-Blocking Desktop Responsiveness:** Heavy PCAP parsing and CSV normalization run inside `QThread` workers coordinated by `WorkerCoordinator`.

---

## 2. Application Layers & Module Responsibilities

```text
+-----------------------------------------------------------------------+
|                          Presentation Layer                           |
|  app/ui/: MainWindow, CommandCenterPage, NetworkMonitorPage (PyQtGraph),|
|           SystemLogsPage, SettingsPage, ModulePlaceholderPage         |
+-----------------------------------------------------------------------+
             |                                      ^
             v (triggers jobs)                      | (progress/results)
+-----------------------------------------------------------------------+
|                       Background Worker Layer                         |
|  app/workers/: PcapImportWorker, DatasetImportWorker, WorkerCoordinator|
+-----------------------------------------------------------------------+
             |
             v
+-----------------------------------------------------------------------+
|                       Service & Domain Layer                          |
|  app/services/: SystemStatusService, TelemetryService, DatasetService |
|  app/telemetry/: PcapIngestor, BidirectionalFlowExtractor, Policy     |
|  app/datasets/: Catalog, DatasetInspector, DatasetNormalizer          |
|  app/schemas/: StandardFlowFeatures & source mapping adapters         |
+-----------------------------------------------------------------------+
             |                                      |
             v                                      v
+-------------------------------+    +----------------------------------+
|      Persistence Layer        |    |       Core & Config Layer        |
|  app/database/:               |    |  app/core/ & app/config/:        |
|  DatabaseManager (WAL SQLite) |    |  AppPaths, AppSettings,          |
|  + Phase 1/2 ORM Models       |    |  Rotating Redacted Logger        |
+-------------------------------+    +----------------------------------+
```

---

## 3. Phase 2 Subsystem Architecture

### Network Ingestion & Flow Extraction (`app/telemetry/`)
1. **Validation (`validate_capture_file`):** Checks file existence, `.pcap`/`.pcapng` extension, minimum header length (24 bytes), and magic bytes before opening.
2. **Streaming Parsing (`PcapIngestor`):** Uses Scapy `PcapReader` / `PcapNgReader` to read packets one by one without loading full capture files into memory. Each packet is wrapped in an isolated try/except block so malformed or non-IP frames increment `packets_malformed` without halting ingestion.
3. **Bidirectional Flow Aggregation (`BidirectionalFlowExtractor`):** Maps endpoints to a canonical undirected 5-tuple key, tracking forward (initiator -> responder) and reverse packets/bytes, TCP flag counts, Welford online packet-size & inter-arrival time statistics, idle (`60s`) and active (`300s`) timeouts, bounded `max_active_flows` (`50,000`), and 1-second `TimeBucketMetric` aggregates.

### Dataset Management & Normalization (`app/datasets/` & `app/schemas/`)
1. **Supported Catalog (`catalog.py`):** Pre-seeded metadata and official manual download instructions for **CICIDS2017** and **UNSW-NB15** (never auto-downloading multi-gigabyte archives).
2. **Inspection (`DatasetInspector`):** Loads CSVs in chunks (`25,000` rows) with UTF-8/Latin-1 fallback, strips CICIDS-style header whitespace, and computes missing values, `+/-inf` counts, duplicate row counts, class distributions, imbalance ratios, minority-class flags (`<5%`), numeric summary statistics, categorical top values, and top numeric feature correlations.
3. **Normalization (`DatasetNormalizer`):** Copies raw CSVs to `data/raw_datasets/`, writes normalized CSVs to `data/processed_datasets/`, documents every transformation (whitespace cleanup, duplicate handling, numeric coercion, `+/-inf` -> `NaN`, IQR outlier inspection without silent deletion, median/`UNKNOWN` imputation, label normalization), and maps samples into `FlowFeatureEnvelope` (`StandardFlowFeatures` `aegis.flow.v1`) without oversampling/undersampling.

### Database Extensions (`app/database/`)
- `processing_jobs` — background worker progress, status, and errors.
- `network_captures` — file metadata, SHA-256, packet valid/malformed counts, flow counts.
- `network_flows` — bidirectional flow summaries with endpoint and protocol indexes (no packet-level rows or payloads).
- `flow_features` — JSON-serialized raw features, normalized features, metadata, and isolated `ground_truth_label`.
- `telemetry_events` — time-bucketed traffic series for fast `PyQtGraph` rendering.
- `dataset_metadata` & `dataset_imports` — public dataset catalog plus per-import inspection summaries and normalization audit logs.

---

## 4. Phase 3 Machine Learning Architecture (`app/ml/`, `app/services/ml_service.py`, `app/workers/ml_workers.py`)

### Feature Schema & Preprocessing (`app/ml/feature_pipeline.py`)
- Models strictly consume the **24 canonical attributes** of `aegis.flow.v1` (`protocol` categorical + 23 numeric flow duration, directional packet/byte, packet-size, IAT, and TCP-flag features).
- Non-negative sanitization in `app/schemas/flow_schema.py` converts invalid negative sentinels (such as CICFlowMeter `Flow Duration = -1` / `Flow Packets/s = -2000000.0`), `+/-inf`, and undefined rates on zero-duration flows into `None` (`NaN`) before Pydantic validation, preserving genuine zeros while keeping `StandardFlowFeatures` (`ge=0`) strict.
- `prepare_dataset_frame()` runs `_audit_raw_feature_quality()` and per-row mapping/label validation, emitting a `preprocessing_audit` (raw/retained/rejected counts, rejection reasons, per-feature missing/infinite/invalid counts, zero-duration count, valid label count, class distribution) stored in `ml_experiments.preprocessing_config_json`.
- `assert_no_forbidden_features()` rejects target labels (`Label`, `attack_cat`, `aegis_normalized_label`), IP addresses (`src_ip`, `dst_ip`), IDs, timestamps, or file metadata from entering `X`.
- `build_sklearn_preprocessor()` uses `SimpleImputer(strategy="median", keep_empty_features=True)` (plus optional `StandardScaler`) for numeric features and `OneHotEncoder(handle_unknown="ignore")` for `protocol`, **fitted exclusively on `X_train`**.

### Data Leakage Prevention & Splitting (`app/ml/splitting.py`)
- `LeakageSafeSplitter` inspects conflicting labels, removes exact duplicate feature vectors before splitting (`deduplicate_before_split=True`), supports `group_stratified` (`StratifiedGroupKFold` on endpoint pairs), `time_ordered`, and `stratified` splits, and writes a `LeakageAuditReport` verifying `0` cross-split feature-hash overlap.

### Training, Evaluation & Model Registry (`app/ml/trainer.py`, `evaluator.py`, `registry.py`)
- **Supervised Threat Classification:** `RandomForestClassifier`, `ExtraTreesClassifier`, `HistGradientBoostingClassifier` (supporting `class_weight="balanced"`). Binary decision thresholds are tuned on **Validation** probabilities only; final **Test** splits remain untouched until final evaluation.
- **Anomaly Detection:** `IsolationForest` fitted on benign training flows when available (or full `X_train`), producing continuous anomaly scores (`-decision_function`) explicitly distinguished from attack probabilities.
- **Artifact Storage & Versioning:** Versioned `.joblib` bundles + `.meta.json` sidecars stored in `data/models/` (gitignored), enforced inside `models_dir` and validated via mandatory SHA-256 checksum + `FLOW_SCHEMA_VERSION == "aegis.flow.v1"` (`ModelRegistry`) before deserialization.
- **Database Tracking & Recovery:** `ml_experiments`, `trained_models`, `flow_predictions`, `cross_dataset_evaluations`, and `ml_generalization_reports` in SQLite (`3.2.0-phase3.5`) link every model run, prediction, and external capture audit cleanly, while `recover_interrupted_runs()` resets crashed `"running"` jobs on startup.
- **Cross-Dataset Generalization (`app/ml/cross_dataset.py` & `generalization.py`):** Evaluates frozen source-trained models and port-agnostic/scaled candidates on unseen external captures using `bundle.preprocessor.transform()` only and preserved validation thresholds, computing `BENIGN` FPR, `ATTACK` FNR, `ks_2samp` distribution shifts, and exact cross-capture overlap checks. (See [SECURITY.md](SECURITY.md) for trust boundaries.)

### Hardware & Reproducibility Notes
- Configured for CPU-only workstations (`n_jobs=1`, deterministic `random_seed` propagated to splits, estimators, and permutation importance).

---

## 5. Phase 4 Individual AI Agents Architecture (`app/agents/`, `app/services/agent_service.py`, `app/workers/agent_workers.py`)

### Modular Agent Layer & Deterministic Fallback
- **Common Contract (`app/agents/base.py`, `schemas.py`):** Every defensive agent inherits `BaseSecurityAgent`, validates typed `AgentInput` parameters, enforces `Event`-based cancellation, records ordered `reasoning_steps` + traceable `EvidenceItem` references, and returns `AgentResult` (`deterministic_fallback` vs `ollama_hybrid`).
- **Optional Local LLM Adapter (`app/agents/llm_client.py`):** `OllamaClient` probes `GET /api/tags` and calls `POST /api/generate` via stdlib `urllib.request` strictly on demand with defensive system guardrails. If Ollama is disabled or unreachable, agents automatically fall back to deterministic rule/statistical/metadata analysis without error.
- **Six Independent Agents:**
  1. `NetworkMonitoringAgent` consumes `network_captures`, `network_flows`, and `telemetry_events` (reusing `DatabaseManager`).
  2. `ThreatDetectionAgent` reuses `MLService` (`validate_registered_model`, `evaluate_network_flows`, `get_latest_predictions_by_flow`) without retraining models.
  3. `LogAnalysisAgent` inspects rotating `logs/aegis.log` and SQLite `system_events` with regex redaction.
  4. `ThreatIntelligenceAgent` pairs `LocalJsonThreatIntelAdapter` (`data/threat_intel/local_indicators.json`) with `OptionalHttpThreatIntelAdapter` while classifying RFC1918 vs unverified public indicators honestly.
  5. `InvestigationAgent` correlates persisted `agent_runs` or explicit `context_data` into a chronological incident timeline with zero Phase 5 LangGraph state-graph orchestration.
  6. `IncidentResponseAgent` generates prioritized advisory defensive recommendations (`P1`–`P4`) with zero automated OS/network mutations.
- **Persistence & Desktop Execution:** `AgentRunRecord` (`agent_runs`, schema `4.0.0-phase4`) stores inputs, outputs, warnings, and timings; `AgentExecutionWorker` runs agents on background `QThread`s feeding `AIAgentsPage`.

---

## 6. Phase 5 LangGraph Multi-Agent Orchestration (`app/orchestration/`, `app/services/orchestration_service.py`, `app/ui/pages/investigation_lab_page.py`)

### Supervisor-Led `StateGraph` Architecture
- **Compiled Graph (`InvestigationOrchestrator`):** Uses `langgraph.graph.StateGraph(InvestigationState)` with `START -> supervisor`, conditional routing to all 6 Phase 4 agent nodes (wrapped around `AgentService.get_agent()`), return edges `agent -> supervisor`, and terminal `finalize -> END`.
- **Prerequisite-Aware Routing & Bounded Second Pass:** Before dispatching, the supervisor snapshots local SQLite flows, validated ML model count, rotating log state, and Threat Intel feed count — skipping unavailable stages with explicit `missing_evidence` notices rather than fabricating detections. If upstream nodes uncover new IPs (`allow_second_pass=True`), the supervisor routes one bounded second pass to `ThreatIntelligenceAgent` before moving to `InvestigationAgent` correlation and `IncidentResponseAgent` advisory guidance.
- **Provenance & Traceability:** Every evidence artifact and finding preserves `originating_agent`, `agent_name`, execution `step`, and `evidence_id` references across `investigations` (`SCHEMA_VERSION = "5.0.0-phase5"`).
- **In-Process Architecture (No Internal FastAPI Bridge Needed):** Because PySide6, `QThread` workers, SQLAlchemy, Scikit-learn, and LangGraph already share one local process cleanly, introducing a separate FastAPI HTTP daemon would add unnecessary localhost network attack surface and socket failure modes; see [DECISIONS.md](DECISIONS.md) (`ADR-019`).

---

## 7. Phase 6 Integrated ML + Multi-Agent Pipeline (`6.0.0-phase6`)

### Unified ML-to-Recommendation Flow
- **Graph Topology:** `START -> supervisor -> ml_inference -> threat_detection -> [network_monitoring, log_analysis, threat_intelligence (+ optional 2nd pass)] -> investigation -> incident_response -> finalize -> END`.
- **Validated Deduplicated Inference Node (`ml_inference`):** Runs `MLService.select_validated_model()` (enforcing directory containment, SHA-256 verification, and `aegis.flow.v1` compatibility) and scores persisted flows cleanly using `force_re_evaluate=False` by default so repeated runs reuse existing `(flow_id, model_id)` `FlowPrediction` records with linked `experiment_id` and `evaluation_uid` provenance.
- **Explainable ML Agent Handoff (`ThreatDetectionAgent`):** Consumes `FlowPrediction` records scoped strictly to `model_id`, surfaces top feature drivers from parent `MLExperiment.feature_importance_json`, flags near-threshold uncertainty or non-probabilistic `IsolationForest` anomaly scores, and detects multi-flow co-occurrence clusters (`ml_attribute_cluster`) without inventing causality.
- **5-Tier Epistemic Separation (`epistemic_sections`):** `ConsolidatedInvestigationResult` and SQLite `investigations` (`SCHEMA_VERSION = "6.0.0-phase6"`) explicitly partition `verified_facts`, `ml_predictions` (`is_verified_incident=False`), `agent_interpretations`, `threat_intelligence_matches`, and `analyst_recommendations` (`human_approval_required=True`). See `ADR-020` and `ADR-021`.

---

## 8. Phase 7 Incident Investigation, Evidence Registry & Reporting (`7.0.0-phase7`)

### Lifecycle, Provenance & Reporting Layers
- **Incident & Evidence Layer (`app/incidents/`, `app/services/incident_service.py`, `app/database/models/incident.py`):** `IncidentRecord` tracks `Critical..Informational` severity, `New -> Investigating -> Contained -> Resolved -> Closed` lifecycle, `Suspected` vs `Confirmed` verification state, linked investigation IDs, immutable `IncidentHistoryRecord` entries, `IncidentNoteRecord` notes/conclusions, and `IncidentEvidenceRecord` items with canonical SHA-256 checksums and `is_analyst_generated` origin flags.
- **Reporting Engine (`app/reports/`, `app/services/report_service.py`, `app/workers/incident_workers.py`):** `build_incident_report_payload()` assembles 17 structured sections cleanly separating ML hypotheses from verified facts and analyst conclusions; `render_pdf_report()` builds paginated ReportLab PDFs with `_NumberedCanvas` page numbers and wrapped tables; `render_json_report()` writes canonical UTF-8 JSON; `ReportService` enforces `data/reports/` containment, secret redaction, content-digest deduplication, and SHA-256 verification off the Qt thread via `ReportExportWorker`. See `ADR-022` and `ADR-023`.

---

## 9. Liquid Glass Desktop Design System (`app/ui/`)

- **Visual Theme & Performance (`app/ui/themes/dark_theme.py`, `app/ui/components/glass.py`):** Uses deep obsidian charcoal (`#090C10`), ambient radial washes (`_LiquidGlassCanvas`), translucent RGBA QSS surfaces, and lightweight native `QPainter` specular edge highlights rather than heavy `QGraphicsBlurEffect` stacks so scrolling tables and live PyQtGraph charts remain fluid on Windows 11.
- **Accessibility & Motion (`prefers_reduced_motion`):** Honors `AppSettings.reduced_motion` (`AEGIS_REDUCED_MOTION`), offscreen Qt test environments, Win32 `SPI_GETCLIENTAREAANIMATION`, and the live `SettingsPage` `GlassToggle` to bypass `AnimatedPageStack` and `GlassToggle` animations on demand.
- **13 Reusable Controls (`app/ui/components/`):** `GlassPanel`, `GlassButton`, `GlassIconButton`, `GlassSidebar`, `GlassCard`, `GlassInput`, `GlassSearchBar`, `GlassDialog`, `GlassTabBar`, `GlassBadge`, `GlassToggle`, `GlassTable`, and `GlassNotification`.

---

## 10. Phase 8.1 Security & Production Hardening (`app/core/security.py`, Hardened Boundaries)

1. **Trust Boundaries:** Local workstation files inside `AppPaths.data_dir` (raw/processed CSVs, SQLite database, `data/models/`, `data/reports/`, `data/threat_intel/`) are isolated via `ensure_within_directory()` and protected-directory write guards. External HTTP endpoints (Ollama local runtime and opt-in external TI HTTP adapters) are untrusted boundaries guarded by `validate_http_url()`, `NoRedirectHandler`, 1 MB bounded reads, and `urllib` timeouts.
2. **Model Integrity & Deserialization Risks:** `ModelRegistry.load_and_validate()` performs single-read in-memory buffering (`<= 512 MB`) and mandatory SHA-256 verification before deserialization (eliminating TOCTOU races), deserializes through `RestrictedModelUnpickler` (class/module allowlist blocking Python code-execution globals such as `os.system`/`eval`), validates `ColumnTransformer` + scikit-learn estimator types and thresholds (`validate_loaded_bundle_types`), and cross-checks bundle metadata against SQLite `TrainedModel` records in `MLService`.
3. **Evidence Provenance:** `InvestigationOrchestrator` and `IncidentService` classify factual local telemetry/log lines (`system_log_line`, `network_flow`, `local_threat_intel`) separately from statistical ML predictions (`ml_predictions`), unauthenticated external TI (`external_threat_intel`), and advisory responses (`human_approval_required=True`). Ollama synthesis wraps untrusted evidence inside `<untrusted_telemetry_evidence>` delimiters as passive data.
4. **Local Data Storage:** SQLite (`7.0.0-phase7`) enables `PRAGMA foreign_keys=ON`, `PRAGMA busy_timeout=15000`, `WAL` journal mode, `verify_integrity()` (`PRAGMA quick_check`), forward-only schema downgrade rejection, and secret redaction across logs, `ProcessingJob`, `AgentRunRecord`, `InvestigationRecord`, and `SystemEventRecord` via shared `redact_sensitive_text()` and key-aware `redact_nested_value()`.
5. **Optional Integrations:** Startup and investigations degrade cleanly when Npcap/libpcap, Ollama, or external TI adapters are absent; external TI lookups enforce public-host SSRF rejection, circuit breaking after 3 consecutive transport errors, and `.local`/private-CIDR egress filtering.
6. **Safe Import/Export Practices:** PCAP imports enforce file-size (`2 GB`), packet-count (`5M`), $O(\log N)$ active-flow heap eviction, and completed-flow (`250k`)/bucket (`100k`) limits; CSV imports enforce `1 GB` caps and NUL-byte binary rejection; CSV/detection exports neutralize leading spreadsheet formulas in both headers and non-numeric cells (`DatasetNormalizer._neutralize_csv_formulas`), disallow accidental overwrite by default, and protect application directories; incident report exports enforce `data/reports/` containment, overwrite prevention, and streaming SHA-256 verification.
7. **Phase 8.2 Performance Architecture (`app/ml/feature_pipeline.py`, `app/ml/registry.py`, `app/database/database.py`):** Structured `cicids2017`/`unsw_nb15` preprocessing uses vectorized NumPy/Pandas arrays matching single-row Pydantic validation bit-for-bit, verified SHA-256 model artifacts hit a bounded 8-slot in-memory LRU cache only after live disk checksum verification, and SQLite maintains 6 targeted performance indexes alongside single-pass protocol aggregation without altering schema `7.0.0-phase7`.
8. **Phase 8.3 & 8.4 Windows Bundle & Per-User Data Isolation (`app/core/paths.py`, `app/main.py`, `packaging/`):** PyInstaller `--onedir` GUI builds (`AEGIS.exe` + `_internal/`) strictly separate read-only bundled assets (`assets/`, `defaults/models/`) from per-user writable data inside `%LOCALAPPDATA%\AEGIS\` (`data/`, `config/`, `logs/`), seed and verify the 7 bundled default models via `MLService.bootstrap_builtin_models()` / `audit_persisted_models()` without touching user models across upgrades, and expose `--diagnostic`, `--self-check`, and `--version` startup options wrapped by an Inno Setup 6 (`PrivilegesRequired=lowest`) installer (`AEGIS_Setup_0.8.3.exe`).
9. **Known Limitations:** Live packet sniffing requires Npcap; `RestrictedModelUnpickler` narrows pickle globals to exact `sklearn`/`numpy` entries (`ALLOWED_PICKLE_GLOBALS`) rather than replacing `.joblib` with ONNX/safetensors, so untrusted third-party `.joblib` files remain disallowed; Windows executables are not Authenticode-signed; Windows paths inside local DB metadata reflect local workstation filenames cleanly unless externalized. (See [SECURITY.md](SECURITY.md) and [RELEASE_NOTES_v0.8.3.md](RELEASE_NOTES_v0.8.3.md) for full details.)

---

## 11. Phase 9 Advanced Intelligence, Evaluation & Correlation Architecture (`9.0.0-phase9`)

- **Advanced ML Evaluation & Governance (`app/ml/advanced_evaluation.py`, `ml_service.py`):** Evaluates compatible models cleanly without target leakage (`assert_no_forbidden_features`, `exact_row_overlap` audit), computes holdout Platt calibration (`Brier`/`ECE`) solely for supported supervised models while explicitly flagging `IsolationForest` decision outputs as uncalibrated anomaly scores, tracks KS (`ks_2samp`) + PSI feature drift against reference datasets, records analyst `DetectionFeedbackRecord` verdicts, and requires explicit analyst-triggered `promote_model()` calls before production promotion.
- **Public Threat Intelligence & Offline Cache (`app/intel/feeds.py`, `threat_intel_service.py`, `phase9.py`):** Normalizes and deduplicates `IPv4`, `IPv6`, `CIDR`, `Domain`, `URL`, `Hash`, and `CVE` indicators from zero-key public feeds (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`) into SQLite `threat_intel_iocs` with source attribution, retrieval timestamps, and TTL expiry. External fetches remain opt-in pull-only; zero local telemetry is ever transmitted externally.
- **Non-Causal Correlation & Shared Blackboard (`app/correlation/engine.py`, `correlation_service.py`, `app/orchestration/graph.py`):** Normalizes flows, CSV imports, security logs, investigations, and cached/local IOCs into sliding-window correlation clusters (`RULE_MULTI_SOURCE_IOC_COINCIDENCE`, `RULE_REPEATED_SUSPICIOUS_ENDPOINT`, `RULE_LOG_FLOW_TEMPORAL_OVERLAP`, `RULE_CROSS_INVESTIGATION_RECURRENCE`), propagates findings/contradictions/information gaps across LangGraph via `shared_blackboard`, and renders entity/case graphs via lightweight `RelationshipGraphWidget`.

---

## 12. Phase 10 Autonomous SOC Intelligence Architecture (`10.0.0-phase10`)

- **Authorized Telemetry Monitor & Deterministic Rules (`app/telemetry/live_monitor.py`, `live_monitor_service.py`, `app/rules/engine.py`, `rules_service.py`):** Adds explicit-consent live interface/controlled PCAP replay monitoring (`LiveMonitorSession` with Npcap probe, safe BPF regex allowlist, bounded `queue.Queue` drop metrics, pause/resume/stop) feeding canonical `NetworkFlow`/`FlowFeature` tables alongside 7 deterministic behavioral rules (`AEGIS-RULE-001`..`007`) with versioned custom overrides and non-causal caveats.
- **Explainable Risk, Asset Inventory, Case Automation & Curation (`app/risk/`, `risk_service.py`, `asset_service.py`, `incident_service.py`, `ml_service.py`):** Computes weighted 0–100 priority scores cleanly separated from severity/confidence/confirmation, tracks deduplicated `asset_entities` & `entity_relations` without inventing external ownership, manages checklists/milestones/evidence review/case packages, and connects full ML explainability to controlled human-approved curation exports (`docs/PHASE10_IMPLEMENTATION.md`).
