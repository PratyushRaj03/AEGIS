# AEGIS Architectural & Technology Decisions

This document records major technical choices made during AEGIS development and the rationale behind them.

---

## Phase 1 Decisions
- **ADR-001:** Native PySide6 Desktop UI over Web/Electron frameworks for local security and low overhead.
- **ADR-002:** Inline SVG vector iconography via `QtSvg` for DPI-independent rendering without binary icon packs.
- **ADR-003:** Pydantic settings validation (`AppSettings`) + `SensitiveDataFilter` redaction in rotating logs.
- **ADR-004:** SQLite with WAL mode (`PRAGMA journal_mode=WAL`) and SQLAlchemy 2.0 ORM.
- **ADR-005:** Explicit `is_demo` provenance tracking separating live local diagnostics from future placeholders.
- **ADR-006:** Incremental dependency installation per phase.

---

## Phase 2 Decisions

## ADR-007: Streaming Scapy Readers (`PcapReader`/`PcapNgReader`) & Header-Only Extraction
- **Decision:** Parse offline `.pcap` and `.pcapng` files using Scapy `2.8.0` streaming readers (`PcapReader` / `PcapNgReader`) and extract only L3/L4 header metadata into `PacketMetadata`.
- **Reasoning:** Avoids loading large captures into memory (`rdpcap`), works natively in Python 3.13 without requiring external Npcap/WinPcap drivers for offline analysis, and enforces privacy by never storing or exposing packet payloads.

## ADR-008: Aggregated Flow & Time-Bucket Persistence Instead of Per-Packet Database Rows
- **Decision:** Persist aggregated bidirectional `NetworkFlow` records and 1-second `TelemetryEvent` buckets in batched SQLAlchemy transactions (`BATCH_SIZE = 500`), rather than inserting one SQLite row per packet.
- **Reasoning:** Storing every packet in SQLite creates severe I/O bottlenecks on multi-hundred-megabyte captures. Aggregated flows and time buckets keep database size compact and enable sub-100ms `PyQtGraph` chart queries.

## ADR-009: Separate Raw vs. Processed Datasets and Defer Imbalance Resampling
- **Decision:** Keep user-imported CSVs untouched in `data/raw_datasets/`, write normalized outputs to `data/processed_datasets/`, and inspect/flag class imbalance without applying oversampling or undersampling.
- **Reasoning:** Preserves raw evidence integrity, documents every preprocessing step reproducibly, and defers resampling strategy decisions (e.g., SMOTE vs class weights) to Phase 3 model training to avoid data leakage.

## ADR-010: Four-Part `FlowFeatureEnvelope` Separation (`aegis.flow.v1`)
- **Decision:** Store `raw_features`, `normalized_features` (`StandardFlowFeatures`), `metadata`, and `ground_truth_label` as separate fields in `FlowFeatureEnvelope` and `flow_features`, keeping unmapped fields as `None`.
- **Reasoning:** Harmonizes heterogeneous schemas (`pcap_flow`, `cicids2017`, `unsw_nb15`, `custom_csv`) for future ML models while preventing ground-truth labels from leaking into model input vectors and avoiding fabricated values for missing attributes.

## ADR-011: `QObject` `WorkerCoordinator` Managing Dedicated `QThread` Workers
- **Decision:** Execute PCAP and CSV pipelines via `BaseIngestionWorker(QObject)` moved to `QThread` instances managed by a `QObject`-based `WorkerCoordinator` parented to `MainWindow`.
- **Reasoning:** Keeps the PySide6 UI responsive with real-time progress and cooperative cancellation (`threading.Event`), while ensuring thread cleanup (`thread.finished -> deleteLater`) executes safely on the main GUI thread and cancels cleanly on window close.

## ADR-012: `--no-ff` Merge Strategy & Backup Branch Retention for Phase 2
- **Decision:** Merge `origin/feat/phase2-telemetry` (`d265287`) into `main` using `git merge --no-ff` (`82897c7` on 2026-12-11) and retain `feat/phase2-telemetry` instead of squashing or deleting it immediately.
- **Reasoning:** Preserves all 9 atomic Phase 2 development commits in history, keeps a clean merge boundary for rollback/auditing, and avoids unrequested branch deletion.

---

## Phase 3 Decisions

## ADR-013: CPU-Friendly Scikit-learn Baselines Prior to Deep Learning
- **Decision:** Implement `RandomForestClassifier`, `ExtraTreesClassifier`, `HistGradientBoostingClassifier`, and `IsolationForest` using Scikit-learn `1.10.0` before introducing heavy GPU/PyTorch deep learning models.
- **Reasoning:** Tabular flow features (`aegis.flow.v1`) perform strongly with tree/gradient-boosted ensembles on standard laptop CPUs with fast training, deterministic `random_seed` reproducibility, and interpretable feature importances.

## ADR-014: Pre-Split Feature Deduplication & Train-Only `ColumnTransformer`
- **Decision:** Deduplicate exact feature vectors before splitting (`LeakageSafeSplitter`), prefer endpoint-pair group splits when cardinality permits, fit `ColumnTransformer` strictly on `X_train`, and tune binary thresholds exclusively on `X_val`.
- **Reasoning:** Cybersecurity flow datasets frequently contain repeated flows and host-pair bursts; splitting without deduplication or fitting scalers/imputers globally leaks test distribution into training and inflates reported accuracy artificially.

## ADR-015: Separate Anomaly Scores from Attack Probabilities & SHA-256 Model Bundles
- **Decision:** Persist `anomaly_score` separately from `confidence_or_probability` in `FlowPrediction`, and validate `.joblib` artifacts via SHA-256 checksum + `aegis.flow.v1` schema checks (`ModelRegistry`).
- **Reasoning:** Prevents `IsolationForest` outlier scores from being misinterpreted as calibrated attack probabilities and ensures incompatible or tampered artifacts fail cleanly before inference.

## ADR-016: Map CICFlowMeter Negative Sentinels & Undefined Zero-Duration Rates to `NaN` for Train-Only Imputation
- **Decision:** Keep Pydantic `ge=0`/`ge=0.0` constraints intact on `StandardFlowFeatures`, and coerce upstream negative sentinel values (e.g., `Flow Duration = -1`, `Flow Packets/s = -2000000.0`, negative `Flow IAT`) as well as `+/-inf`/undefined rates on zero-duration flows to `None` (`NaN`) with full per-feature audit logging rather than weakening schema bounds or dropping valid flows silently.
- **Reasoning:** Preserves genuine zeros (`duration_sec == 0.0`), prevents dataset-specific bug artifacts from breaking validation or skewing models with impossible `-2e6` rates, and guarantees imputation uses training-split medians only via `SimpleImputer` in `build_sklearn_preprocessor()`.

## ADR-017: Opt-In Binary Attack Mapping & Frozen-Pipeline Cross-Dataset Audit
- **Decision:** Isolate binary cross-dataset mapping (`BENIGN -> BENIGN`, `Bot -> ATTACK`, `DDoS -> ATTACK`) behind explicit `label_mapping_mode="binary_attack"` and `evaluate_model_cross_dataset()`, persisting results in `cross_dataset_evaluations` separately from existing model artifacts and strictly blocking `preprocessor.fit()` or threshold tuning on external data.
- **Reasoning:** Preserves original multiclass/specific labels in existing experiments, prevents external evaluation data from leaking into preprocessing or operating thresholds, and exposes cross-attack-family degradation honestly via Macro F1, FPR/FNR, and KS distribution-shift telemetry.

## ADR-018: Port-Agnostic 22-Feature Subset (`port_agnostic_22`) & Multi-Strategy Split Auditing
- **Decision:** Provide opt-in `port_agnostic_22` feature selection (excluding raw `src_port`/`dst_port`), train-only `RobustScaler`, timestamp-sorted `time_ordered` splitting, and persisted `GeneralizationReportRecord` comparisons rather than masking single-attack transfer failures.
- **Reasoning:** Empirical Phase 3.5 forensics proved baseline trees relied heavily (`20.2%`–`37.0%`) on capture-specific ports (`8080`, `80`) and endpoint overlap inflated stratified accuracy, while cross-attack generalization remained limited even after regularization — making multi-strategy auditing essential before model deployment.

---

## Phase 4 & 5 Decisions

## ADR-019: In-Process LangGraph StateGraph Orchestration Without Mandatory FastAPI HTTP Bridge
- **Decision:** Execute `InvestigationOrchestrator` (`langgraph==1.3.3`) directly in-process inside `OrchestrationWorker` (`QThread`) instead of spawning a separate localhost FastAPI HTTP service.
- **Reasoning:** AEGIS is a single-user native PySide6 desktop workstation whose database, telemetry, ML inference, and 6 agent instances reside in the same Python process. Avoiding an extra internal HTTP daemon eliminates localhost socket attack surface, authentication boilerplate, port collisions, and process lifecycle fragility while preserving strict UI/logic isolation via `OrchestrationService`.

---

## Phase 6 Decisions

## ADR-020: Dedicated Pre-Agent `ml_inference` Node & Model-Scoped Deduplicated `FlowPrediction` Storage
- **Decision:** Add a dedicated `ml_inference` node before `threat_detection` in `InvestigationOrchestrator`, scope prediction lookups by `(flow_id, model_id)` (`get_predictions_for_model`), store `experiment_id` and `evaluation_uid` on `FlowPrediction`, and reuse existing predictions unless `force_re_evaluate=True`.
- **Reasoning:** Prevents duplicate database bloat when running multi-agent investigations repeatedly on the same capture and prevents newer evaluations from a second model from shadowing predictions belonging to the currently selected model.

## ADR-021: Five-Bucket Epistemic Separation in Coordinated Investigation Results
- **Decision:** Partition `ConsolidatedInvestigationResult` (`epistemic_sections`) into `verified_facts`, `ml_predictions` (`is_verified_incident=False`), `agent_interpretations`, `threat_intelligence_matches`, and `analyst_recommendations` (`ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED`).
- **Reasoning:** Ensures analysts never confuse probabilistic classifier outputs or continuous `IsolationForest` anomaly outliers with verified security logs, checksum checks, or IOC hits, preserving scientific rigor alongside Phase 3.5 cross-domain caveats.

---

## Phase 7 Decisions

## ADR-022: Mandatory `Suspected` Initialization on Investigation-to-Incident Conversion
- **Decision:** Every incident created automatically from an automated `InvestigationRecord` via `IncidentService.create_from_investigation()` initializes with `confirmation_state="Suspected"`, regardless of ML probabilities or heuristic severities. Transitioning to `Confirmed` requires explicit analyst action recorded in `IncidentHistoryRecord`.
- **Reasoning:** Prevents ML misclassifications or single-capture domain-shift false positives from automatically elevating into confirmed incident records without human verification.

## ADR-023: Sandboxed `data/reports/` Exports with Digest-Based Deduplication (ReportLab + JSON)
- **Decision:** Use ReportLab (`5.1.3`) native flowables and canonical UTF-8 JSON written strictly inside `paths.reports_dir` (`data/reports/`), keyed by canonical SHA-256 `content_digest` (excluding volatile `report_exported` audit timestamps) and non-clobbering `{stem}_{report_uid}.{ext}` filenames.
- **Reasoning:** Prevents path traversal/overwrites, keeps exported reports reproducible and tamper-evident via file SHA-256 digests, and avoids duplicate export bloat across identical unchanged incident bundles unless `force_regenerate=True`.
