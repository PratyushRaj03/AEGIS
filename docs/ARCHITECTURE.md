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

## 9. UI Phase 1 Apple-Inspired Desktop Design System (`app/ui/`)

### Native PySide6 Theme, Glass Surfaces & Component Architecture
- **Palette & Typography (`app/ui/themes/dark_theme.py`, `app/main.py`):** Uses deep obsidian-charcoal backgrounds (`#090C10`), layered dark surfaces (`#10141C`–`#232D3F`), hairline borders (`#202837`), `Segoe UI Variable Text/Display` + `Inter 18pt` + `Consolas` font tokens, restrained `#0A84FF` / `#38BDF8` accents, and an explicit `QPalette` (`build_dark_palette()`) preventing Fusion light defaults inside scroll areas, table headers, and tab corners.
- **Shared Controls (`app/ui/components/`):** `MetricCard` and `SectionPanel` draw crisp top specular glass edges via `paintEvent`; `MainWindow` renders an ambient radial charcoal canvas via `_AmbientRootWidget`; `TopHeader` integrates live SQLite, AI readiness, and open-incident alert badges triggering non-blocking `NotificationToast` overlays; `SidebarNav` displays dynamic version/phase posture and rounded capsule selection across all 10 routes; `chart_theme.style_plot_widget()` standardizes PyQtGraph plots across `NetworkMonitorPage` and `ModelLaboratoryPage`.
- **Command Center Dashboard (`app/ui/pages/command_center.py`, `app/services/system_status.py`):** Renders real SQLite telemetry across 5 KPI cards, 3 Bento summary panels (`Network Activity`, `Threat & ML Status`, `AI Agents & Graph`), live `Recent Investigations` and `Recent Incidents` tables, and `Activity Timeline` events with zero fabricated data and zero schema modifications.
- **Canonical Multi-Dataset Label Taxonomy (`app/ml/feature_pipeline.py`, `cross_dataset.py`, `datasets/`):** `normalize_target_label()` & `get_attack_family()` preserve distinct CICIDS2017 & UNSW-NB15 attack families in multiclass mode (`label_mapping_mode="preserve"`) while handling Windows-1252 en-dash/whitespace variants cleanly, dropping blank all-NaN rows in `DatasetNormalizer`, and projecting binary/multiclass supervised models cleanly to `BENIGN` vs `ATTACK` with strict unknown-label rejection.

---

## 10. UI Milestone 2 SOC Operations Modules (`app/ui/pages/`, `app/services/threat_intel_service.py`)

- **Threat Detection Console (`app/ui/pages/threat_detection_page.py`, `DatabaseManager.query_flow_predictions()`, `MLService.export_detections()`):** Queries `FlowPrediction` joined with `NetworkFlow` with SQL filter pushdown (`search_text`, `predicted_class`, `model_id`, `protocol`, `date_from`/`date_to`), strictly isolates supervised probabilities from `IsolationForest` outlier scores, joins parent `MLExperiment` feature importances with canonical `FlowFeature` values, and supports formula-neutralized CSV/JSON exports plus Investigation Lab and `Suspected` Incident creation/linking.
- **Threat Intelligence Workbench (`app/services/threat_intel_service.py`, `app/ui/pages/threat_intelligence_page.py`, `ThreatIntelEnrichmentWorker`):** Reuses `LocalJsonThreatIntelAdapter`, `OptionalHttpThreatIntelAdapter`, and `ThreatIntelligenceAgent` for offline IOC CRUD (`ipv4`, `ipv6`, `cidr`, `domain`, `url`, `hash`), validated `.json`/`.csv` import, private-IP egress protection, and Agent/Investigation/Incident handoffs.
- **Investigation, Incident & Dashboard Enhancements:** Adds `"custom"` LangGraph node selection, `_EvidenceItemDialog` inspection, side-by-side Investigation Comparison, `IncidentReportsPage` confirmation/date filters & `Defensive Actions` tab, and clickable KPI/table drill-downs plus `Recent Detections` / `Processing Jobs` tables on `CommandCenterPage`.
