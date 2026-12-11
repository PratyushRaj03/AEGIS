# AEGIS Phase Log

Tracks phase completion status, verification results, commit history, and pending roadmap items.

---

## Phase 2: Telemetry Foundation, Dataset Acquisition & Network Traffic Analysis

- **Status:** **COMPLETE** (on feature branch `feat/phase2-telemetry`, awaiting review before merge)
- **Completion Date:** 2026-12-11
- **Repository:** `https://github.com/PratyushRaj03/AEGIS` (branch `feat/phase2-telemetry`)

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
- `.\.venv\Scripts\ruff.exe check .` → **All checks passed!** (0 errors)
- `.\.venv\Scripts\pytest.exe` → **22 passed in 2.40s** (all Phase 1 + Phase 2 tests)
- Live Windows GUI smoke test importing synthetic PCAP + CICIDS2017 CSV via background `QThread` workers, rendering `PyQtGraph` charts, populating Flow Explorer (`12` flows) and Dataset Explorer (`1` import), updating Command Center, and inspecting `System Logs` → **Passed**

### Phase 2 Commit History (Branch `feat/phase2-telemetry`)
| Hash | Commit Title |
| :--- | :--- |
| `5c77891` | `chore: install Scapy and Pandas for Phase 2 telemetry and datasets` |
| `c562ede` | `feat(db): extend SQLite models, schema upgrades, and flow feature schema` |
| `80b48b4` | `feat(telemetry): implement streaming PCAP ingestion and bidirectional flow extractor` |
| `b0266ae` | `feat(data): implement cybersecurity dataset inspection and normalization framework` |
| `6ad6149` | `feat(workers): add Qt background ingestion workers and telemetry/dataset services` |
| `07200f4` | `feat(ui): implement Network Monitor workstation and enhanced System Logs` |
| `0b2bdb0` | `test(telemetry): add PCAP, flow, dataset, worker, and UI integration tests` |

*(Final Phase 2 UI polish & documentation commit appended immediately after this log entry; see `git log`.)*

### Deferred to Future Phases (Strict Scope Control)
- **Phase 3:** Custom ML anomaly detection & threat classification (`PyTorch`, `Scikit-learn`), model training, and `Model Laboratory`.
- **Phase 4:** `Investigation Lab` correlation and `Threat Intelligence` IOC lookups.
- **Phase 5:** `LangGraph`, `Ollama` local LLM integration, `FastAPI` AI bridge, and automated `Incident Reports`.

---

## Phase 1: Project Foundation, GitHub Initialization & Desktop Application Shell
- **Status:** **COMPLETE** (on `main`)
- **Completion Date:** 2026-12-10
- **Tests Executed:** `pytest` (10 passed), `ruff check .` (0 errors), live GUI smoke verification.
