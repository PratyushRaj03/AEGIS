# AEGIS Phase 10 — Autonomous SOC Intelligence Implementation Guide

**Version:** `0.10.0` | **Branch:** `feat/phase10-autonomous-soc-intelligence` | **Schema:** `10.0.0-phase10`

---

## 1. Authorized Live Telemetry & Monitoring (`Phase 10.1`)

Implemented in `app/telemetry/live_monitor.py` and `app/services/live_monitor_service.py`:

- **Explicit Authorization & Privacy Guardrails:** Enforces `CaptureAuthorizationPolicy.ALLOW_AUTOMATIC_CAPTURE = False` and `ALLOW_DEFAULT_PROMISCUOUS = False`. Every live sniffing or controlled replay request is rejected unless `operator_authorized=True` and promiscuous capture is `False`.
- **Npcap / Driver Probing:** `probe_live_monitor_capabilities()` probes Scapy/Npcap (`wpcap.dll`) and local network interfaces without launching any background capture. When Npcap is absent (such as default Windows hosts without Npcap installed), AEGIS reports Npcap unavailability honestly while supporting controlled local PCAP or loopback replay offline.
- **BPF Filter Validation:** `validate_capture_filter()` enforces a strict character and keyword allowlist (`tcp`, `udp`, `icmp`, `ip`, `host`, `net`, `port`, etc.) and rejects shell metacharacters or oversized inputs.
- **Bounded Queue & Backpressure:** `LiveMonitorSession` uses a bounded `queue.Queue(maxsize=...)` with explicit `packets_received`, `packets_dropped`, and `flows_emitted` tracking, thread-safe `pause()` / `resume()` / `stop()` controls, and non-blocking `NetworkMonitorPage` polling (`QTimer`) inside the **Live Telemetry Monitor** tab.

---

## 2. Deterministic Behavioral Detection Rules (`Phase 10.2`)

Implemented in `app/rules/engine.py` and `app/services/rules_service.py`:

- **7 Built-in Defensive Rules:**
  - `AEGIS-RULE-001`: Repeated Failed or Short Probe Connections
  - `AEGIS-RULE-002`: Unusual Connection Burst Volume
  - `AEGIS-RULE-003`: Unexpected Protocol/Port Combination
  - `AEGIS-RULE-004`: Suspicious DNS Packet Burst or Payload Size
  - `AEGIS-RULE-005`: Unusual Outbound Data Transfer Volume
  - `AEGIS-RULE-006`: Local Threat Intelligence IOC Match
  - `AEGIS-RULE-007`: Recurring Multi-Window Endpoint Activity
- **Rule Management & Non-Causality:** Supports custom rule creation, threshold/window editing (with automatic rule version increment), enabling/disabling, and dry-run `replay_rules_on_sample()`. Every emitted `RuleMatchRecord` preserves evidence references and an explicit caveat stating that a deterministic heuristic match does **not** prove malicious intent or root causality without corroborating investigation evidence.

---

## 3. Explainable Risk Scoring & Prioritization (`Phase 10.3`)

Implemented in `app/risk/scorer.py` and `app/services/risk_service.py`:

- **Configurable Scoring (`aegis.risk.v1`):** Aggregates weighted inputs (`severity`, `ml_evidence`, `rule_matches`, `ioc_matches`, `correlation_strength`, `evidence_quality`, `recurrence_context`) alongside explicit uncertainty penalties for missing evidence gaps, unconfirmed state, or False Positive dismissal.
- **Epistemic Separation:** Strictly separates `severity`, `risk_score` (0–100), `ml_confidence`, `correlation_confidence`, and `confirmation_state` (`Suspected`, `Confirmed`, `False Positive`, `Unconfirmed`). Persists factor breakdowns in `incident_risk_assessments` for historical risk trend visualization and priority ranking.

---

## 4. Asset & Entity Inventory (`Phase 10.4`)

Implemented in `app/services/asset_service.py`:

- Extracts and deduplicates IPv4/IPv6 endpoints, external domains, observed services/protocols, and analyst-supplied hosts into `asset_entities` and directed edges in `entity_relations`.
- Explicitly classifies private RFC 1918 / link-local / loopback addresses (`is_private_ip=True`) while marking unattributed public/external endpoints as `Unknown Ownership` (`is_unknown_asset=True`) without fabricating ASN, geo-location, or owner identity.
- Supports manual analyst overrides (`analyst_corrected=True`) and exports nodes/edges to the Liquid Glass `RelationshipGraphWidget`.

---

## 5. Investigation Automation & Case Management (`Phase 10.5`)

Implemented in `app/services/incident_service.py`:

- Adds configurable case checklists (`case_checklist_items`), shift handoff milestones (`case_milestones`), evidence review state transitions (`unreviewed -> verified / disputed / excluded`), shift handoff summaries (`build_handoff_summary()`), and path-contained, redacted SHA-256 case packages (`export_investigation_package()`).

---

## 6. Detection Explainability & Controlled Curation Loop (`Phase 10.6`)

Implemented in `app/services/ml_service.py`:

- `get_full_detection_explainability()` unifies model provenance, raw/calibrated threshold status, feature snapshots, matched behavioral rules, cached IOC hits, uncertainty notes, and non-causal warnings.
- Supports feedback verdicts including `needs_investigation` and `insufficient_evidence`, queues candidate samples in `curated_training_samples` (`pending_review`), requires explicit `approved_for_training` review, and exports approved rows cleanly inside `data/datasets/processed/`. Registered production models and SHA-256 checksums are **never** automatically modified or retrained from feedback.

---

## 7. Security, Privacy & Known Limitations

- **Packet Payloads Never Captured:** Both live monitor and offline PCAP ingestors discard raw packet payloads and extract header metadata only.
- **Npcap Requirement on Windows:** Real NIC live sniffing requires installing Npcap with administrative/capture permissions on Windows. Without Npcap, only controlled PCAP and loopback replay monitoring is available offline.
- **Advisory-Only Response:** Checklist actions, containment steps, and incident handoffs remain human-authorized only; no automated host blocking or active network scanning occurs.
