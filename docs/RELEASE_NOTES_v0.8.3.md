# AEGIS v0.8.3 Release Notes (Phase 8 Release Candidate)

**Release Date:** 2026-12-23  
**Version:** `0.8.3` (`7.0.0-phase7` SQLite schema)  
**Target Platform:** Windows 10 / Windows 11 (x64 standalone GUI + Inno Setup 6 per-user installer)

---

## Highlights Since `v0.7.0`

### 1. Security Hardening (`Phase 8.1` — Merged to `main` `b497f19`)
- **TOCTOU-Free Verified Model Deserialization (`app/core/security.py`, `app/ml/registry.py`):** Models are read once into bounded memory (`<= 512 MB`), SHA-256 verified before deserialization, loaded solely through `RestrictedModelUnpickler` (`39`-entry exact `(module, name)` `ALLOWED_PICKLE_GLOBALS` allowlist), type-validated, and cross-checked against SQLite metadata under a strict trusted-artifacts-only policy.
- **SSRF & External Network Controls:** Local services and optional public Threat Intelligence adapters enforce `validate_http_url()`, `is_ssrf_blocked_host()`, HTTP 3xx redirect blocking (`NoRedirectHandler`), credential stripping, 3-failure circuit breaking, and disabled-by-default external lookups.
- **Secret Redaction & Pipeline Bounds:** Comprehensive redaction across logs, SQLite persistence, settings UI, and reports; $O(\log N)$ heap eviction and bounds for PCAP (`2 GB`/`5M` pkts) and CSV (`1 GB`, NUL-byte rejection, extended CSV formula neutralization); SQLite `PRAGMA quick_check` + `busy_timeout`; safe `WorkerCoordinator.shutdown()` signal detachment.

### 2. Performance Optimization (`Phase 8.2` — `feat/phase8-performance-optimization`)
- Vectorized `cicids2017`/`unsw_nb15` preprocessing (`prepare_dataset_frame()` speedup verified cleanly; 12k ML pipeline `2.0024s -> 1.0311s`, flow inference `5,893 -> 7,324 flows/s`, 5x verified model loads `7.57 ms -> 2.25 ms`, real 25k Friday-Morning preprocessing `7.197s -> 2.0452s`).
- Added 6 non-destructive SQLite indexes, single-pass `CASE` protocol overview queries, shallow `DatasetInspector` copies, and reproducible `scripts/benchmark_phase8.py`.

### 3. Standalone Windows Packaging & Installer (`Phase 8.3` — `feat/phase8-windows-packaging`)
- Clean separation between read-only install bundle (`assets/`, `defaults/models/`) and per-user writable data (`%LOCALAPPDATA%\AEGIS\`).
- First-launch automatic seeding & SHA-256 validation of 7 built-in models without overwriting custom user models or active selections on upgrades.
- Built standalone `dist/AEGIS/AEGIS.exe` (PyInstaller 6.22.3) and `dist/installer/AEGIS_Setup_0.8.3.exe` (Inno Setup 6.7.3) with `--diagnostic`, `--self-check`, `--version` flags, Windows icon, crash-dialog logging, and upgrade/uninstall user-data preservation.

### 4. Clean-Environment Release Validation (`Phase 8.4` — `feat/phase8-release-validation`)
- Verified `108/108` pytest tests, `ruff check .`, `compileall`, `pip check`, real CICIDS2017 + PCAP end-to-end orchestration & PDF/JSON export, and automated isolated clean-Windows installer lifecycle validation (`scripts/validate_installer_lifecycle.ps1`).

---

## Verified Checksums & Artifact Sizes

- `dist/AEGIS/AEGIS.exe` — `37,830,262` bytes (`SHA-256: 53ea57251c52091d815b61af610af61f64a28fce9b8bdf86e235fad0ff06473c`)
- `dist/installer/AEGIS_Setup_0.8.3.exe` — `111,364,886` bytes (`SHA-256: 72bec4059bddbb77bf4f46a59027fd1c050bd4933637ac4df5a358dc77069522`)

---

## Known Limitations

- **Unsigned Executables:** Binaries are not Authenticode-signed (Windows SmartScreen may show an unknown-publisher warning until signed).
- **Live Network Capture:** Offline `.pcap`/`.pcapng` and `.csv` ingestion work out of the box; live interface capture requires Npcap on Windows and remains disabled by default policy.
- **Offline LLM:** Local LLM synthesis is optional and disabled by default unless local Ollama (`127.0.0.1:11434`) is running; deterministic synthesis fallback handles offline investigations cleanly.
- **Distribution Shift & Local Encryption:** Single-capture statistical classifiers experience recall drop across unseen attack families (`Phase 3.5`); local SQLite DB and exported files depend on Windows user profile ACLs rather than SQLCipher disk encryption.
