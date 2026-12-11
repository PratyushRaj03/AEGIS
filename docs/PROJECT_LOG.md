# AEGIS Project Log

Chronological engineering log of implemented features, modifications, and bug fixes across all phases.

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
