# AEGIS Phase 10.10 — Windows Release Acceptance & Deployment Validation Report

**Target Release:** `v0.10.0` (`SCHEMA_VERSION = 10.0.0-phase10`)  
**Acceptance Branch:** `feat/phase10-windows-release-acceptance`  
**Verified Base Branches:** `main` (`83e93da503547722f4ad98440130b868d0125e9f`), `feat/phase9-advanced-threat-intelligence` (`d28bb6ced489b690208ffed9a2c08a94267ed42d`), `feat/phase10-autonomous-soc-intelligence` (`0cb820f16f4e8857dc9c31652128824b557885ef`)

---

## 1. Acceptance Verdict Summary

| Area | Status | Evidence & Notes |
| :--- | :--- | :--- |
| Windows Installer Build (`AEGIS_Setup_0.10.0.exe`) | **PASS** | Compiled per-user (`PrivilegesRequired=lowest`) Inno Setup 6.7.3 installer in `dist/staging_v0.10.0/installer/` without overwriting `v0.8.3` or `v0.9.0`. |
| Standalone Bundle (`dist/staging_v0.10.0/AEGIS/AEGIS.exe`) | **PASS** | PyInstaller 6.22.3 `--onedir` build (`38,018,516` bytes) bundling `Phase 9` & `Phase 10` modules + 7 default models. |
| Isolated Clean-Environment Lifecycle Test | **CONDITIONAL PASS** | Verified fresh silent install -> `--self-check` (`exit 0`, `7/7` models, `6` agents, `10` modules) -> GUI `--diagnostic` launch -> upgrade -> uninstall preserving DB/reports -> reinstall in isolated `%TEMP%` sandbox stripped of repo `PATH`/`PYTHONPATH`/`.venv`. Separate clean Windows VM/bare-metal machine test remains `NOT VERIFIED`. |
| DB Upgrade Chain (`7 -> 9 -> 10`), Recovery & Backup Restore | **PASS** | Verified in `tests/test_phase10_release_acceptance.py`: pre-upgrade SQLite snapshot created, historical incidents/investigations/evidence/reports/settings/models preserved, interrupted job/report recovery active, backup restore valid, repeated startup idempotent. |
| Live Monitoring & Bounded Backpressure | **CONDITIONAL PASS** | `LiveMonitorSession` bounded queue drops (`500` pkts -> `468` dropped, `32` cap), BPF allowlist, explicit auth/promiscuous denial, and `start/pause/resume/stop` loopback replay all passed. Real NIC sniffing via `npcap_live` is `NOT VERIFIED` on this host because Npcap (`wpcap.dll`) is not installed. |
| Security Acceptance & Offline Resilience | **PASS** | SSRF (`127.0.0.1`, metadata, credentials, `javascript:`), redirect blocking, TLS CA handler, secret redaction in JSON/packages, malformed PCAP/feed rejection, report path containment, and SHA-256 verification passed. SQLite/exports rely on Windows OS ACLs (no at-rest SQLCipher encryption). |
| Full Application Regression Suite | **PASS** | `pytest -q`, `ruff check .`, `python -m compileall -q app tests scripts`, and `pip check` executed with 0 failures (`125 passed` including Phase 10 acceptance suite). |
| Code Signing / Authenticode | **CONDITIONAL PASS** | `Get-AuthenticodeSignature` reports `NotSigned` honestly for both binaries; SmartScreen warning documented until commercially signed. |

---

## 2. Measured Performance & Resource Telemetry

Measured on Windows 11 Build `26300` (`scripts/benchmark_phase8.py --json-only` + frozen & lifecycle probes):
- **Frozen `AEGIS.exe --self-check` Cold Execution:** `4,404.7 ms` (`exit 0`)
- **Installed GUI Idle Working Set RSS (`AEGIS.exe --diagnostic`):** `325.77 MB`
- **Python Core Bootstrap (`bootstrap_application`):** `0.4155 s` (`5.60 MB` traced peak, `5.58 MB` idle traced)
- **CSV Ingestion (12,000 CICIDS2017 rows):** `2.343 s` (`5,121.6 rows/s`, `26.05 MB` peak)
- **ML Training (12,000 rows):** `1.0452 s` (`model_load_5x_mean_ms = 2.24 ms`)
- **ML Flow Inference (1,300 flows):** `0.1702 s` (`7,637.2 flows/s`)
- **PCAP Extraction & Storage (3,000 packets / 1,300 flows):** `2.3757 s` (`1,262.8 pkts/s`, `16.95 MB` peak)
- **Loopback Replay Bounded Monitor (24 pkts / 4 flows):** `0.45 MB` traced peak (`0` drops); sustained `500`-packet overflow into `queue_maxsize=32` dropped `468` packets under `< 5 MB` traced peak
- **Event Correlation Run:** `0.0141 s`; **LangGraph Investigation Pipeline:** `1.3362 s`
- **Report Exports:** PDF `0.7193 s` (`13,255` B), JSON `0.644 s` (`2,255,641` B)
- **Graceful Shutdown:** `shutdown_application(ctx)` completed in `0.0051 s`; `CloseMainWindow()` wait harness hit `5,089.9 ms` exit wait under non-focused console launch.

---

## 3. Staged Artifacts & SHA-256 Checksums (`dist/staging_v0.10.0/`)

```text
aaf205c44410873f889cf51de8b15905ce66b878cbb22706c30b0cb3445de23f  dist/staging_v0.10.0/AEGIS/AEGIS.exe
6f2ab55a9e25a507012460d89578c2cb1da112dc3ee2a9015ccb1f4d3fa8900b  dist/staging_v0.10.0/installer/AEGIS_Setup_0.10.0.exe
```

Prior release artifacts remained unmodified:
- `dist/staging_v0.9.0/AEGIS/AEGIS.exe`: `008da9244f1d550d2e79a9851e44226020a21249841ba4b7bc602a119d89d708`
- `dist/AEGIS/AEGIS.exe` (`v0.8.3`): `53ea57251c52091d815b61af610af61f64a28fce9b8bdf86e235fad0ff06473c`
- `dist/installer/AEGIS_Setup_0.8.3.exe`: `72bec4059bddbb77bf4f46a59027fd1c050bd4933637ac4df5a358dc77069522`
