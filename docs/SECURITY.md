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
- **Human-Attested Confirmation & Zero Auto-Execution:** Investigations convert strictly as `confirmation_state="Suspected"`, and exported defensive recommendations preserve `ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED` (`auto_executed=False`).
- **Concurrency & Crash Recovery (`app/database/database.py`):** `ReportService` guards concurrent same-target `(incident_id, format)` exports via `_active_lock`, reuses verified identical artifacts by `content_digest`, cleans partial artifacts on `WorkerCancelledError`, and marks orphaned `"running"` `incident_reports` as `"failed"` on startup.

---

## 9. UI Milestone 2 Threat Detection & Threat Intelligence Controls

- **Private / Reserved IP Egress Block (`app/agents/threat_intel_agent.py`):** `ThreatIntelligenceAgent` enforces `_is_private_or_reserved_ip()` **before** invoking `OptionalHttpThreatIntelAdapter`, guaranteeing RFC1918/loopback/link-local/reserved addresses are never transmitted externally even when optional HTTP lookup is enabled, and sanitizes external JSON fields with `redact_sensitive_text()`.
- **IOC Path Traversal & Format Containment (`app/services/threat_intel_service.py`):** `_resolve_feed_path()` blocks `/`, `\`, `..`, and `:` characters prior to `ensure_within_directory()` inside `data/threat_intel/`; `import_local_file()` caps reads at `10 MB`; and `validate_and_classify_indicator()` validates canonical IPv4, IPv6, CIDR, Domain, HTTP(S) URL, and cryptographic hash syntax.
- **Detection Export Sanitization & Non-Auto-Confirming Triage (`app/services/ml_service.py`, `app/ui/pages/threat_detection_page.py`):** `MLService.export_detections()` neutralizes CSV formula injection via `DatasetNormalizer._neutralize_csv_formulas()` and redacts sensitive strings before disk writes, while `ThreatDetectionPage` initializes every ML-originated incident strictly as `confirmation_state="Suspected"`.
