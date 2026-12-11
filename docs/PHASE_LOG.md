# AEGIS Phase Log

Tracks phase completion status, verification results, commit history, and pending roadmap items.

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
