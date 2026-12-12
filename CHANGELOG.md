# Changelog

All notable changes to **AEGIS** are documented in this file.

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
