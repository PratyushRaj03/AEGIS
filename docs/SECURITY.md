# AEGIS Security Architecture & Release Verification

AEGIS is designed as an offline-first, defensive cybersecurity desktop workstation. This document summarizes the enforced security controls verified during the Phase 3 pre-merge audit.

---

## 1. Local Data & Privacy Boundaries

- **Header-Only PCAP/PCAPNG Telemetry (`app/telemetry/pcap_ingestor.py`):** Streaming `PcapReader` / `PcapNgReader` parses only timestamps, L3 IPs, protocol numbers, L4 ports, TCP flags, and wire lengths. Raw packet payloads are never collected, persisted, or exposed.
- **Capture Authorization Policy (`app/telemetry/capture_authorization.py`):** Automatic background capture and default promiscuous capture are permanently disabled (`ALLOW_AUTOMATIC_CAPTURE = False`, `ALLOW_DEFAULT_PROMISCUOUS = False`). Offline user-selected captures take priority.
- **No Unauthorized Network Scans or External Egress:** AEGIS performs zero active port scans, exploitation, packet injection, or telemetry exfiltration.

## 2. File & Artifact Security Controls

- **Model Artifact Integrity & Trust Boundary (`app/ml/registry.py`, `app/services/ml_service.py`):**
  - Every serialized `.joblib` pipeline has a SHA-256 checksum recorded in SQLite (`trained_models.artifact_sha256`) and sidecar `.meta.json` manifests.
  - `ModelRegistry.load_and_validate()` enforces directory containment inside `data/models/` (`allowed_dir`) and requires `expected_sha256` verification (`require_sha256=True`) **before** `joblib.load()` deserialization, refusing unverified or tampered artifacts.
- **Path Traversal & Symlink Containment (`app/core/paths.py`, `app/services/dataset_service.py`, `app/datasets/normalizer.py`):**
  - `sanitize_filename_stem()` strips directory traversal characters (`..`, `/`, `\`) before naming stored copies.
  - `ensure_within_directory()` verifies raw dataset copies remain inside `data/raw_datasets/`, normalized exports inside `data/processed_datasets/`, and managed CSV reads inside `data/`.
- **CSV Formula Injection Neutralization (`app/datasets/normalizer.py`):**
  - `_neutralize_csv_formulas()` prefixes non-numeric string cells beginning with `=`, `+`, `@`, `\t`, `\r` (or non-numeric leading `-`) with `'` when writing processed CSV files, preventing spreadsheet formula execution while preserving numeric columns verbatim.

## 3. Database, Secrets, and Logging Controls

- **SQLite Parameterization (`app/database/database.py`):** Queries use SQLAlchemy 2.0 ORM expressions and fixed DDL pragmas without user-interpolated SQL strings. WAL mode (`PRAGMA journal_mode=WAL`) and foreign keys (`PRAGMA foreign_keys=ON`) are active.
- **Crash Recovery (`recover_interrupted_runs()`):** On startup, `bootstrap_application()` marks any leftover `"running"` `processing_jobs`, `ml_experiments`, or `cross_dataset_evaluations` rows from prior crashes as `"failed"` and logs a `WARNING` event.
- **Credential & Secret Redaction (`app/config/logging_config.py`, `.gitignore`):**
  - `SensitiveDataFilter` redacts passwords, API keys, Bearer tokens, and GitHub/API token patterns before writing to `logs/aegis.log`.
  - `.gitignore` excludes `.env`, credentials, `.db` files, `logs/`, `/dataset/`, `/models/`, `/experiments/`, and binary `.csv`/`.pcap`/`.joblib` files while explicitly keeping `app/database/models/ml.py` tracked.

## 4. Machine Learning Leakage Controls

- **Forbidden Column Guards:** `assert_no_forbidden_features()` blocks target labels (`Label`, `attack_cat`, `aegis_normalized_label`), IP addresses, `Flow ID`, timestamps, and filenames from entering `X`.
- **Train-Only Fitting & Validation-Only Thresholds:** Pre-split feature deduplication (`LeakageSafeSplitter`), `SimpleImputer` / `RobustScaler` / `OneHotEncoder` fitting on `X_train` only, validation-only threshold selection (`X_val`), and strict frozen evaluation on held-out/external test captures (`external_refit=False`, `external_threshold_tuning=False`).

---

## 5. Phase 4 Agent & Threat Intelligence Security Boundaries

- **Read-Only & Advisory-Only Agent Policy (`app/agents/`):** No Phase 4 agent executes shell commands, modifies firewall/OS settings, blocks IP addresses automatically, or launches active network scans. `IncidentResponseAgent` explicitly marks every recommendation `ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED` (`auto_executed: False`).
- **Threat Intelligence Containment & Honesty (`app/agents/threat_intel_agent.py`):**
  - Local IOC JSON filenames must carry `.json` extensions and are validated via `ensure_within_directory()` inside `data/threat_intel/`.
  - Optional HTTP adapters require explicit opt-in configuration, `http`/`https` scheme validation, short timeouts, and a `1 MB` maximum HTTP response size limit (`_MAX_TI_HTTP_BYTES`); RFC1918/private IPs and unavailable external lookups are never reported as verified malicious or clean hits.
- **Defensive Prompt, Bounded Reads & Redaction Guards (`app/agents/llm_client.py`, `log_analysis_agent.py`, `agent_service.py`):**
  - `OllamaClient` caps HTTP reads at `1 MB` (`_MAX_HTTP_RESPONSE_BYTES`) and sends only structured verified findings/evidence JSON inside a defensive system prompt.
  - `LogAnalysisAgent` streams log files cleanly via `deque(maxlen=max_lines)` and applies `redact_sensitive_text()` over extracted log lines.
  - `AgentService` recursively redacts credentials/tokens inside persisted `AgentRunRecord.input_json` payloads before SQLite storage and enforces a per-`agent_id` concurrency lock (`_active_agents`).
- **Interrupted Agent Run Recovery (`app/database/database.py`):** Startup `recover_interrupted_runs()` marks any crashed `"running"` `agent_runs` rows as cleanly `"failed"`.

---

## 6. Phase 5 LangGraph Orchestration Safeguards

- **Loop, Step & Timeout Bounds (`app/orchestration/graph.py`):** `InvestigationOrchestrator` checks cooperative `cancel_event`, elapsed wall-clock `timeout_sec`, and `step_count >= max_steps` (plus LangGraph `recursion_limit`) on every `supervisor` turn so infinite routing loops cannot occur.
- **Oversized & Malformed Request Bounds (`app/orchestration/schemas.py`):** `InvestigationRequest` restricts `indicators` (`<= 100` entries, `<= 255` chars), restricts `agent_parameters` keys to the 6 registered agents, and enforces a `32 KB` parameter JSON limit.
- **Duplicate Concurrency & Secret Redaction (`app/services/orchestration_service.py`):** `OrchestrationService` enforces a mutually exclusive `_active_lock` (`_is_running`), recursively applies `redact_sensitive_text()` over persisted `InvestigationRecord.request_payload_json`, `title`, and `focus_indicator`, and uses SQLite crash recovery (`recover_interrupted_runs()`) for orphaned `"running"` `investigations`.
- **Zero Auto-Execution & Minimized Attack Surface:** Consolidated recommendations inherit `ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED` (`auto_executed: False`), and all orchestration executes strictly in-process without opening unauthenticated HTTP/FastAPI sockets.

---

## 7. Phase 6 Integrated ML + Agent Provenance & Reliability Guards

- **SHA-256 & Containment Before Every ML Investigation:** Both `ml_inference` and `ThreatDetectionAgent` call `MLService.select_validated_model()` / `validate_registered_model()` which enforce `models_dir` containment, `require_sha256=True`, and `aegis.flow.v1` schema compatibility before deserializing any `.joblib` artifact.
- **No Unintended Duplicate Scoring or Cross-Model Shadowing:** `FlowPrediction` stores `experiment_id` + `evaluation_uid`, `get_predictions_for_model()` scopes lookups strictly by `model_id`, and `evaluate_network_flows()` reuses existing predictions unless `force_re_evaluate=True` is explicitly chosen.
- **Strict Fact-vs-Prediction Separation:** Every ML finding and `epistemic_sections["ml_predictions"]` entry is flagged `is_verified_incident: False`; continuous `IsolationForest` outlier scores remain cleanly isolated from supervised class probabilities; and multi-flow `ml_attribute_cluster` findings state statistical co-occurrence without claiming causality.
- **Safe Schema Upgrade (`6.0.0-phase6`):** `_ensure_table_columns()` checks `PRAGMA table_info(...)` before issuing additive `ALTER TABLE` statements, preserving existing Phase 1–5 data during upgrade.

---

## 8. Phase 7 Incident & Report Export Security Safeguards

- **Export Path Containment & Traversal Blocking (`app/services/report_service.py`):** All PDF and JSON exports are strictly contained inside `AppPaths.reports_dir` (`data/reports/`) via `ensure_within_directory()` and explicit pre-check blocking path separators (`/`, `\`, `..`, `:`) in custom filenames, plus non-clobbering `{stem}_{report_uid}.{ext}` naming.
- **Sensitive Information Redaction & Report Integrity (`app/reports/report_builder.py`, `json_renderer.py`, `pdf_renderer.py`):** `build_incident_report_payload()` runs recursive `redact_nested_value()` across all 17 sections (incident narrative, evidence payloads, analyst notes, and metadata) before PDF/JSON serialization, records canonical SHA-256 digests per evidence item and exported file, and excludes credentials/tokens/passwords from artifacts.
- **Zero Auto-Execution:** Investigations convert strictly as `confirmation_state="Suspected"`, and exported defensive recommendations preserve `ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED` (`auto_executed=False`).
- **Concurrency & Crash Recovery (`app/database/database.py`):** `ReportService` guards concurrent same-target `(incident_id, format)` exports via `_active_lock`, reuses verified identical artifacts by `content_digest`, cleans partial artifacts on `WorkerCancelledError`, and marks orphaned `"running"` `incident_reports` as `"failed"` on startup.

---

## 9. Phase 8.1 Production Security Hardening (`app/core/security.py`)

### Trust Boundaries
- **Local Filesystem Boundary:** Managed directories (`data/raw_datasets/`, `data/processed_datasets/`, `data/models/`, `data/threat_intel/`, `data/reports/`) are enforced with `ensure_within_directory()` (resolving symlinks and blocking `..`/separator escapes); `MLService.export_detections()` also prohibits writes into `app/`, `models_dir`, `threat_intel_dir`, `raw_datasets_dir`, or `data/aegis.db`, and disables accidental overwrites unless explicitly confirmed.
- **External Network Boundary:** `OllamaClient` permits local loopback/LAN HTTP(S) without userinfo (`username:password@`) and blocks HTTP 3xx redirects (`NoRedirectHandler`). `OptionalHttpThreatIntelAdapter` and `AppSettings.threat_intel_external_url` enforce public-host SSRF filtering (`is_ssrf_blocked_host` rejecting `localhost`, `.local`/`.internal`, RFC1918/loopback/link-local `169.254.169.254`/IPv4-mapped IPv6, obfuscated hex/octal/integer IPv4 hosts, malformed hostnames, and fail-closed DNS failures on connection attempts), disable HTTP redirects, build query strings without raw `.format()` crashes, and trip a circuit breaker after 3 consecutive transport failures. External Threat Intelligence remains **disabled by default** (`threat_intel_external_enabled=False`) unless explicitly opted in. Note: DNS pre-resolution checks before `urlopen()` reduce SSRF exposure but do **not** eliminate TOCTOU DNS rebinding by adversarial DNS servers.

### Model Integrity & Deserialization Risks
- `ModelRegistry.load_and_validate()` buffers `.joblib` artifacts once (bounded at `512 MB`), computes SHA-256 over the exact in-memory buffer prior to deserialization (eliminating TOCTOU swap races), deserializes exclusively via `RestrictedModelUnpickler` using an exact `(module, name)` `ALLOWED_PICKLE_GLOBALS` allowlist (`39` understood `scikit-learn`/`NumPy`/`joblib`/`builtins.slice` entries — blocking arbitrary Python callables, reducers, and unexpected sklearn/numpy objects), validates `ColumnTransformer` + expected scikit-learn estimator types and finite decision thresholds, and `MLService` cross-checks bundle identity against SQLite `TrainedModel` metadata. **Trusted-Artifacts-Only Policy:** Even with an exact global allowlist, `.joblib` relies on Python pickle framing and internal object state reconstruction (`BUILD`/`__setstate__`), not an isolated declarative format (such as `safetensors` or ONNX); third-party or unvetted `.joblib` files remain disallowed.

### Evidence Provenance & Prompt Framing
- `InvestigationOrchestrator` and `IncidentService` place factual local logs (`system_log_line`, `system_log_group`, `log_temporal_cluster`) and local telemetry/TI hits into `verified_facts` / `threat_intelligence_matches`, exclude unauthenticated `external_threat_intel` responses from `verified_facts`, and isolate ML predictions as `is_verified_incident=False`.
- `OllamaClient.synthesize_analysis()` frames serialized telemetry/findings inside explicit `<untrusted_telemetry_evidence>` delimiters and instructs the model to treat embedded raw strings passively without following injected instructions. External TI responses safely coerce/clamp `confidence` and ignore malformed/non-finite payloads.

### Input Bounds, Secret Redaction & Database Hardening
- **Telemetry & CSV Caps:** `BidirectionalFlowExtractor` uses $O(\log N)$ min-heap eviction (`heapq`) plus bounded active/completed flows and time buckets; `PcapIngestor` enforces capture size (`2 GB`) and packet count (`5M`) bounds; `load_csv_dataframe()` enforces `1 GB` file size bounds, rejects binary NUL bytes before decoding, and avoids raw catch-all `latin-1` decoding; `DatasetNormalizer._neutralize_csv_formulas()` escapes spreadsheet formulas in CSV headers, bare control prefixes (`\t`, `\r`), non-finite `-inf`/`-nan` strings, and object/string values inside numeric-named columns.
- **Secrets & Logs:** `redact_sensitive_text()` and key-aware `redact_nested_value()` mask JSON key/value secrets, URL userinfo (`scheme://user:pass@`), Base64 `Bearer`/`Basic` tokens, `apikey`/`client_secret`/`private_key`, and token prefixes (`gh*`, `sk-*`) across logs, SQLite job/agent/investigation/system-event records, TI metadata, and `SettingsPage` endpoint tables.
- **SQLite & Worker Resilience:** `DatabaseManager` sets `PRAGMA busy_timeout=15000`, validates table/column identifiers in `_ensure_table_columns()`, runs `PRAGMA quick_check` in `verify_integrity()`/`health_check()`, refuses schema major-version downgrades, and checkpoints WAL on `dispose()`. Services wrap failure-path DB updates via `run_best_effort()`, and `WorkerCoordinator.shutdown()` disconnects external worker UI signals cleanly (`disconnect_external_signals()`), waits up to a shared deadline across `_active` and `_orphaned` threads, and supports safe idempotent repeated calls instead of triggering Qt thread-destruction crashes.

### Known Limitations
- Windows hosts without Npcap/libpcap cannot capture live network traffic (offline PCAP/PCAPNG and CSV imports remain functional).
- Symlink-specific tests in `tests/test_phase8_security_hardening.py` execute when symlink privileges (Developer Mode / elevated shell) are enabled on Windows and gracefully skip symlink creation otherwise (path-traversal containment remains tested unconditionally).
- **At-Rest Data Protection:** `data/aegis.db` (SQLite) and exported `data/reports/` (PDF/JSON/CSV) are stored unencrypted on local disk and rely on OS account file permissions rather than application-managed SQLCipher/file encryption.
- **Worker Cancellation Latency:** Long-running native scikit-learn Cython calls or blocking HTTP sockets cannot be preempted mid-call in Python; detached worker signals are disconnected immediately so destroyed UI widgets are never accessed while OS calls unwind cleanly.
- Statistical ML models remain limited by capture distribution shift (`Cross-Dataset Audit`), and external HTTP threat-intel lookups remain subject to upstream provider accuracy and DNS rebinding risks when opted in.

---

## 10. Phase 9 Security & Epistemic Controls

- **Public Feed Ingestion & Zero-Upload Guarantee (`app/intel/feeds.py`, `threat_intel_service.py`):** All public feed URLs (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`) are validated via `validate_http_url(allow_private_hosts=False)`, disallow HTTP redirects (`NoRedirectHandler`), enforce a strict `15 MB` response cap, reject binary NUL payloads and `javascript:`/`data:` URLs or URLs containing embedded userinfo (`user:pass@`), and execute **only** on explicit analyst opt-in without transmitting any local telemetry or flow IPs outbound.
- **Non-Causal Correlation & Feedback Integrity (`app/correlation/engine.py`, `app/ml/advanced_evaluation.py`):** Every correlation cluster carries an explicit non-causal disclaimer, tracks `correlation_confidence` independently of `ml_confidence`, deduplicates evidence by immutable `(source_type, source_ref, source_hash)`, preserves `IsolationForest` scores as non-probabilistic outlier metrics, and gates production model promotion behind analyst review and SHA-256 verification.

---

## 11. Phase 10 SOC Monitoring, Rule, Asset & Curation Security Boundaries

- **Authorized Live Capture & Filter Validation (`app/telemetry/live_monitor.py`, `live_monitor_service.py`):** `LiveMonitorService` enforces `ALLOW_AUTOMATIC_CAPTURE = False` and `ALLOW_DEFAULT_PROMISCUOUS = False`, validates optional BPF strings strictly against an explicit token/character allowlist (`validate_capture_filter()`), reads L3/L4 header metadata only, bounds memory via `queue.Queue(maxsize=...)` with drop accounting, and probes Npcap honestly without elevated/hidden capture threads.
- **Controlled Curation & Redacted Case Packages (`app/services/ml_service.py`, `incident_service.py`):** `queue_curation_sample()` and `export_approved_curation_dataset()` require explicit `approved_for_training` status, verify paths inside `data/datasets/processed/`, and **never** automatically retrain or overwrite SHA-256 verified models; `export_investigation_package()` redacts nested secrets and checks containment inside `data/reports/`.
- **Windows Installer Permissions, OS ACLs vs Disk Encryption & Signing (`packaging/`):** `AEGIS_Setup_0.10.0.exe` installs per-user (`PrivilegesRequired=lowest`) into `%LOCALAPPDATA%\Programs\AEGIS` without requiring admin privileges or deleting `%LOCALAPPDATA%\AEGIS` user data. Windows user-profile NTFS ACLs isolate local SQLite databases and exported reports from other standard users, which is **not** equivalent to encrypted-at-rest storage (`SQLCipher`/BitLocker). Release binaries are currently unsigned (`NotSigned`); verify `SHA256SUMS.txt` before execution (`docs/PHASE10_WINDOWS_RELEASE_ACCEPTANCE.md`).
