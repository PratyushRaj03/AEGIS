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

## 4. Future AI & ML Architecture (Phases 3–5 — Unstarted)
- **Phase 3 (ML Detection — Unstarted):** `PyTorch` and `Scikit-learn` inference pipelines will consume `StandardFlowFeatures` from `flow_features` and `processed_datasets/`, surfacing calibrated anomaly scores in `Threat Detection` and `Model Laboratory`.
- **Phases 4–5 (Correlation & Multi-Agent AI — Unstarted):** `Investigation Lab` will correlate flows and logs; a local `FastAPI` bridge will connect `LangGraph` + `Ollama` agents to SQLite evidence stores for auditable autonomous investigation and reporting.
- **Release Baseline Note:** All Phase 2 subsystems above were merged into `main` via `--no-ff` commit `82897c7` on 2026-12-11 after passing security audit, Ruff, and 22 Pytest checks; `load_csv_dataframe()` remains in-memory after chunked reads for full-table duplicate/correlation analysis.
