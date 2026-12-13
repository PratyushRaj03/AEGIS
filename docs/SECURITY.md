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
