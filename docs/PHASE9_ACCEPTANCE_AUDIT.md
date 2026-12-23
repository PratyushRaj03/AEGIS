# AEGIS — Phase 9 Independent Technical Acceptance Audit

**Audit Target Branch:** `feat/phase9-advanced-threat-intelligence` (audited baseline commit `94eb179382c49a519f5de53a0d1109eccf9b456f`)  
**Audited Main Baseline:** `83e93da503547722f4ad98440130b868d0125e9f` (`v0.8.3`, untouched)

---

## 1. Workstream Verdicts

| Workstream | Verdict | Key Verification & Notes |
| :--- | :--- | :--- |
| **Phase 9.1 — Advanced ML Detection** | **PASS (after defect fix)** | Fixed holdout Platt calibration data-leakage bug in `app/ml/advanced_evaluation.py` using stratified disjoint `train_test_split` (`30%` fit / `70%` evaluation); verified Brier, ECE, KS/PSI drift, FP/FN, `IsolationForest` uncalibrated separation, and explicit promotion gating. |
| **Phase 9.2 — Threat Intelligence Engine** | **PASS (conditional on offline network)** | Verified all 4 parsers (`CISA KEV`, `URLhaus`, `ThreatFox`, `Feodo Tracker`), `javascript:`/userinfo blocking, TLS CA verification (`HTTPSHandler(context=ssl.create_default_context())`), `NoRedirectHandler`, SSRF fail-closed DNS checks, NUL-byte caps, TTL expiry, multi-source dedup, and opt-in external gating. Live internet downloads remain unexercised offline (verified via local snapshots + mocked `OSError` network tests). |
| **Phase 9.3 — Advanced Event Correlation** | **PASS (after defect fix)** | Replaced `events[0]`-anchored clustering in `RULE_REPEATED_SUSPICIOUS_ENDPOINT` and `RULE_CROSS_INVESTIGATION_RECURRENCE` with true sliding two-pointer window `_densest_time_window()`; verified temporal vs cache IOC separation, SHA-256 hash provenance, separate correlation vs ML confidence, and strict non-causal disclaimers. |
| **Phase 9.4 — AI Investigation Intelligence** | **PASS (after defect fix)** | Hardened `shared_blackboard` isolation via `copy.deepcopy` and persisted blackboard state updates in `InvestigationOrchestrator`; verified all 6 agents, contradiction/gap detection, evidence citations, and zero ML/LLM auto-confirmation. |
| **Phase 9.5 — Analyst Experience (PySide6 UI)** | **PASS** | Verified Liquid Glass design continuity, zero QGraphicsBlur overhead, responsive non-blocking background workers (`ModelBenchmarkWorker`, `FeedUpdateWorker`, `CorrelationWorker`), Feedback · Threshold tab, Benchmark · Drift tab, Public Feeds · Cache search, and `RelationshipGraphWidget`. |
| **Phase 9.6 — Validation, DB & Packaging** | **PASS** | Verified `7.0.0-phase7 -> 9.0.0-phase9` upgrade + consistent pre-upgrade snapshot backup + `rollback_phase9_schema()` preserving prior data, full regression tests, `v0.9.0` staged bundle (`dist/staging_v0.9.0/AEGIS/AEGIS.exe --self-check`), and untouched `v0.8.3` installer artifacts. |

---

## 2. Scientific Explanation of High In-Capture vs. Cross-Dataset ML Scores
Evaluation of all 7 registered models against `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (`225,745` rows) vs `Friday-WorkingHours-Morning.pcap_ISCX.csv` drift baseline confirmed:
- Models trained directly on splits of `Friday-Afternoon-DDos` (`aegis_flow_classifier@v1`, `cross_eval_afternoon_binary_rf@v1`) achieved `0.9999` accuracy / `1.0` ROC-AUC **because both training and evaluation come from the same capture distribution** (same `DDoS` attack family, port signatures, and temporal flow distribution).
- Models trained on `Friday-Morning` (`Bot`, `cicids2017_morning_rf@v1`, `aegis_flow_classifier@v2`) dropped to `0.4320` accuracy / `0.3017` macro-F1 / `128,027` false negatives on `Friday-Afternoon-DDos`, accompanied by statistical feature drift `significant_drift (overall_psi = 0.7234)`. Thus high scores reflect in-capture homogeneity, **not** universal cross-family attack generalization.

---

## 3. Defects Identified and Repaired on `feat/phase9-advanced-threat-intelligence`
1. **Stratified Disjoint Calibration Holdout (`app/ml/advanced_evaluation.py`):** Previously fit Platt scaling on slice `[:cal_cut]` and evaluated metrics over `0..N` including those calibration points; repaired to split `cal_idx` (`30%`) / `eval_idx` (`70%` stratified) and score all reported metrics strictly on unseen `eval_idx`.
2. **True Sliding-Window Correlation (`app/correlation/engine.py`):** Replaced single-anchor timestamp checks with sliding two-pointer `_densest_time_window()` across `RULE_REPEATED_SUSPICIOUS_ENDPOINT` and `RULE_CROSS_INVESTIGATION_RECURRENCE` plus explicit timing wording for cross-window cache IOC hits.
3. **Blackboard Deep Isolation & Explicit TLS Handler (`app/orchestration/graph.py`, `app/core/security.py`):** Added `copy.deepcopy` + state persistence for `shared_blackboard` and explicit `HTTPSHandler(context=ssl.create_default_context())` inside `open_http_no_redirect()`.
4. **Targeted Regression Coverage (`tests/test_phase9.py`):** Added disjoint holdout calibration assertions (`calibration_holdout_disjoint`) and dense-burst sliding-window correlation test (`test_phase9_audit_sliding_window_dense_burst_correlation`).
