"""Phase 10 tests for live monitoring, rules, risk, assets, cases, curation, and UI."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pandas as pd
import pytest

from app.core.application import ApplicationContext
from app.core.exceptions import TelemetryError
from app.database.database import DatabaseManager
from app.incidents.schemas import IncidentCreateRequest
from app.ml.trainer import TrainingConfig
from app.risk.scorer import RiskScoringEngine
from app.telemetry.live_monitor import (
    LiveMonitorSession,
    probe_live_monitor_capabilities,
    validate_capture_filter,
)
from app.telemetry.models import PacketMetadata
from app.ui.main_window import MainWindow


def _write_synthetic_cicids_csv(path: Path, *, rows: int = 50) -> Path:
    records = []
    for idx in range(rows):
        is_attack = idx % 5 == 0
        scale = 12.0 if is_attack else 1.0
        records.append(
            {
                "Flow ID": f"192.168.10.{(idx % 5) + 2}-10.0.0.50-{10000 + idx}-80-6",
                "Source IP": f"192.168.10.{(idx % 5) + 2}",
                "Source Port": 40000 + idx,
                "Destination IP": "10.0.0.50",
                "Destination Port": 80 if is_attack else 443,
                "Protocol": 6,
                "Timestamp": f"07/07/2017 10:{10 + (idx % 40):02d}:00",
                "Flow Duration": int(200_000 * scale),
                "Total Fwd Packets": 20 if is_attack else 4,
                "Total Backward Packets": 1 if is_attack else 4,
                "Total Length of Fwd Packets": 4200 if is_attack else 280,
                "Total Length of Bwd Packets": 60 if is_attack else 400,
                "Flow Bytes/s": round(float(16000.0 * scale), 2),
                "Flow Packets/s": round(float(100.0 * scale), 2),
                "Min Packet Length": 40,
                "Max Packet Length": 900 if is_attack else 220,
                "Packet Length Mean": 300.0 if is_attack else 110.0,
                "Packet Length Std": 70.0 if is_attack else 20.0,
                "Flow IAT Mean": 4500.0,
                "Flow IAT Std": 1100.0,
                "Flow IAT Max": 20000.0,
                "Flow IAT Min": 40.0,
                "SYN Flag Count": 4 if is_attack else 1,
                "ACK Flag Count": 1 if is_attack else 4,
                "FIN Flag Count": 0 if is_attack else 1,
                "RST Flag Count": 2 if is_attack else 0,
                "Label": "Bot" if is_attack else "BENIGN",
            }
        )
    pd.DataFrame(records).to_csv(path, index=False)
    return path


def _seed_flows_and_prediction(ctx: ApplicationContext, tmp_path: Path) -> tuple[int, int]:
    """Import CSV, train isolated test model, persist sample flows, and run ML scoring."""
    csv_path = _write_synthetic_cicids_csv(tmp_path / "phase10_train.csv")
    imp = ctx.dataset_service.import_csv_dataset(csv_path)
    exp = ctx.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(
            model_name="p10_rf",
            algorithm="random_forest",
            n_estimators=12,
            max_depth=5,
            random_seed=42,
        ),
        set_active=True,
    )
    model_id = int(exp["model_id"])

    from app.schemas.flow_schema import map_pcap_flow_to_standard

    now = datetime.now(UTC).timestamp()
    flow_dicts = []
    feature_envelopes = []
    for i in range(6):
        fd = {
            "src_ip": "192.168.10.20" if i < 4 else "10.1.0.8",
            "dst_ip": "198.51.100.77" if i < 4 else "10.1.0.1",
            "src_port": 50000 + i,
            "dst_port": 53 if i == 3 else (443 if i >= 4 else 80),
            "protocol": "UDP" if i == 3 else "TCP",
            "first_seen": now + i * 5.0,
            "last_seen": now + i * 5.0 + 2.0,
            "duration_sec": 2.0,
            "fwd_packets": 18 if i < 4 else 2,
            "bwd_packets": 1 if i < 4 else 2,
            "total_packets": 19 if i < 4 else 4,
            "fwd_bytes": 600_000 if i == 2 else (120 if i < 2 else 400),
            "bwd_bytes": 64,
            "total_bytes": 600_064 if i == 2 else (184 if i < 2 else 464),
            "pkt_size_min": 40.0,
            "pkt_size_max": 1200.0 if i == 2 else 90.0,
            "pkt_size_mean": 350.0 if i == 2 else 55.0,
            "pkt_size_std": 120.0 if i == 2 else 12.0,
            "iat_mean": 0.05,
            "iat_std": 0.01,
            "iat_min": 0.005,
            "iat_max": 0.2,
            "tcp_flags": "SYN" if i < 2 else "ACK",
            "tcp_flags_counts": {
                "SYN": 3 if i < 2 else 1,
                "ACK": 1 if i < 2 else 2,
                "RST": 1 if i < 2 else 0,
            },
        }
        flow_dicts.append(fd)
        env = map_pcap_flow_to_standard(fd, source_provenance="pcap_import")
        feature_envelopes.append(
            {
                "schema_version": env.metadata.schema_version,
                "source_type": env.metadata.source_type,
                "raw_features": env.raw_features,
                "normalized_features": env.normalized_features.model_dump(),
                "metadata": env.metadata.model_dump(),
                "ground_truth_label": env.ground_truth_label,
            }
        )
    ctx.database.save_capture_results(
        job_id=None,
        file_name="phase10_seed.pcap",
        file_path=str(tmp_path / "phase10_seed.pcap"),
        file_format="pcap",
        file_size_bytes=512,
        sha256_hash="ab" * 32,
        source_provenance="pcap_import",
        packets_total=90,
        packets_valid=90,
        packets_malformed=0,
        total_bytes=601_000,
        flows=flow_dicts,
        feature_envelopes=feature_envelopes,
        telemetry_buckets=[],
    )
    scored = ctx.ml_service.evaluate_network_flows(model_id=model_id, flow_limit=50)
    assert scored["evaluated_count"] == 6
    dets = ctx.ml_service.query_detections(limit=10)["rows"]
    assert dets
    return model_id, int(dets[0]["prediction_id"])


def test_phase10_database_migration_and_safe_rollback(tmp_path: Path) -> None:
    """Verify v9 -> v10 schema upgrade, pre-upgrade backup, and safe Phase 10 rollback."""
    db_file = tmp_path / "p9_legacy.db"
    db = DatabaseManager(db_file)
    db.initialize("Legacy SOC", "0.9.0", active_phase="Phase 9")

    inc = db.create_incident(
        title="Existing Phase 7 Case",
        description="Must survive Phase 10 upgrade and rollback",
        category="malware",
        severity="High",
        confirmation_state="Suspected",
        status="New",
        assigned_analyst="Analyst One",
    )
    db.rollback_phase10_schema(target_version="9.0.0-phase9")
    db.dispose()

    # Re-open and upgrade to v10
    db_v10 = DatabaseManager(db_file)
    db_v10.initialize("Phase 10 SOC", "0.10.0", active_phase="Phase 10")
    meta = db_v10.get_metadata_map()
    assert meta["schema_version"] == "10.0.0-phase10"

    with sqlite3.connect(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        assert {
            "live_capture_sessions",
            "detection_rules",
            "rule_matches",
            "asset_entities",
            "entity_relations",
            "incident_risk_assessments",
            "case_checklist_items",
            "case_milestones",
            "curated_training_samples",
        }.issubset(tables)
        ev_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(incident_evidence)").fetchall()
        }
        assert {"review_status", "reviewer"}.issubset(ev_cols)

    # Verify rollback cleanly drops Phase 10 tables while keeping Phase 7-9 rows
    db_v10.rollback_phase10_schema(target_version="9.0.0-phase9")
    assert db_v10.get_metadata_map()["schema_version"] == "9.0.0-phase9"
    assert db_v10.get_incident(inc.id) is not None
    db_v10.dispose()


def test_phase10_1_live_monitor_auth_filter_pause_stop_backpressure(
    isolated_context: ApplicationContext,
) -> None:
    """Test authorization gates, BPF allowlist, Npcap honesty, queue drops, and lifecycle."""
    caps = probe_live_monitor_capabilities()
    assert caps.promiscuous_allowed is False
    assert caps.automatic_capture_allowed is False

    assert validate_capture_filter("tcp and port 443") == "tcp and port 443"
    with pytest.raises(TelemetryError):
        validate_capture_filter("tcp; rm -rf /")
    with pytest.raises(TelemetryError):
        validate_capture_filter("badproto foo")

    # Unconfirmed operator request must be rejected cleanly
    with pytest.raises(TelemetryError):
        isolated_context.live_monitor_service.start_session(
            interface_name="loopback-replay",
            operator_authorized=False,
            mode="pcap_replay",
        )

    # Promiscuous mode must be rejected cleanly
    with pytest.raises(TelemetryError):
        isolated_context.live_monitor_service.start_session(
            interface_name="loopback-replay",
            operator_authorized=True,
            promiscuous_requested=True,
            mode="pcap_replay",
        )

    # Bounded queue drop accounting check (unit backpressure)
    sess = LiveMonitorSession(
        session_uid="bp-test-1",
        interface_name="loopback-replay",
        queue_maxsize=16,
    )
    for i in range(40):
        sess.enqueue_packet(
            PacketMetadata(float(i + 1), "127.0.0.1", "127.0.0.1", 50000, 443, "TCP", 64, 0x02)
        )
    bp_stats = sess.snapshot_stats()
    assert bp_stats["packets_received"] == 40
    assert bp_stats["packets_dropped"] == 24
    assert bp_stats["queue_size"] == 16

    # Live session lifecycle: start -> pause -> resume -> stop
    rec = isolated_context.live_monitor_service.start_session(
        interface_name="loopback-replay",
        operator_authorized=True,
        capture_filter="tcp",
        mode="pcap_replay",
        packet_delay_sec=0.01,
    )
    assert rec.operator_authorized is True
    paused = isolated_context.live_monitor_service.pause_session()
    assert paused is not None and paused["status"] == "paused"
    resumed = isolated_context.live_monitor_service.resume_session()
    assert resumed is not None and resumed["status"] == "running"
    stopped = isolated_context.live_monitor_service.stop_session()
    assert stopped is not None and stopped["status"] == "stopped"
    assert len(isolated_context.live_monitor_service.list_sessions()) >= 1


def test_phase10_2_deterministic_rules_replay_and_custom(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify built-in behavioral rules, custom rule updates, IOC hits, and dry-run replay."""
    _seed_flows_and_prediction(isolated_context, tmp_path)
    from app.database.models.phase9 import ThreatIntelIOCRecord

    with isolated_context.database.session_scope() as session:
        session.add(
            ThreatIntelIOCRecord(
                ioc_type="ip",
                canonical_value="198.51.100.77",
                severity="high",
                confidence=0.9,
                source_feed="analyst_curated",
            )
        )

    rules = isolated_context.rules_service.ensure_builtin_rules()
    assert len(rules) >= 7

    custom = isolated_context.rules_service.create_or_update_rule(
        rule_uid="AEGIS-CUSTOM-101",
        name="Low-Threshold Outbound Test Rule",
        description="Test custom deterministic detection rule.",
        severity="High",
        category="outbound_transfer_spike",
        conditions={"min_outbound_bytes": 500_000},
        window_sec=300,
        threshold_val=500_000.0,
        enabled=True,
    )
    assert custom.version == 1
    updated = isolated_context.rules_service.create_or_update_rule(
        rule_uid="AEGIS-CUSTOM-101",
        name="Low-Threshold Outbound Test Rule",
        description="Updated threshold test.",
        severity="High",
        category="outbound_transfer_spike",
        conditions={"min_outbound_bytes": 250_000},
        window_sec=300,
        threshold_val=250_000.0,
        enabled=True,
    )
    assert updated.version == 2

    hits = isolated_context.rules_service.evaluate_stored_flows(limit=500, persist_matches=True)
    hit_uids = {h.rule_uid for h in hits}
    assert "AEGIS-RULE-005" in hit_uids
    assert "AEGIS-RULE-006" in hit_uids
    assert all("does NOT prove malicious intent" in h.uncertainty_note for h in hits)

    sample_hits = isolated_context.rules_service.replay_rules_on_sample(
        sample_flows=[
            {
                "id": 999,
                "src_ip": "10.0.0.99",
                "dst_ip": "198.51.100.77",
                "src_port": 52000,
                "dst_port": 53,
                "protocol": "UDP",
                "packet_count": 30,
                "total_bytes": 8000,
                "first_seen": datetime.now(UTC),
            }
        ],
        known_iocs={"198.51.100.77"},
    )
    assert any(h.rule_uid == "AEGIS-RULE-004" for h in sample_hits)
    assert any(h.rule_uid == "AEGIS-RULE-006" for h in sample_hits)


def test_phase10_3_explainable_risk_scoring_separation(
    isolated_context: ApplicationContext,
) -> None:
    """Verify transparent 0-100 risk scoring keeps severity/ML/corr/confirmation separate."""
    inc_high = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Confirmed High-Confidence Threat",
            description="Verified multi-source intrusion",
            category="intrusion",
            severity="Critical",
            confirmation_state="Confirmed",
            assigned_analyst="Senior Analyst",
        )
    )
    inc_low = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Benign Suspected Outlier",
            description="Analyst dismissed low-risk noise",
            category="anomaly",
            severity="Low",
            confirmation_state="Suspected",
            assigned_analyst="Junior Analyst",
        )
    )

    res_high = isolated_context.risk_service.assess_incident(inc_high.id, persist=True)
    res_low = isolated_context.risk_service.assess_incident(inc_low.id, persist=True)
    assert res_high.risk_score > res_low.risk_score
    assert res_low.confirmation_state == "Suspected"
    assert res_high.confirmation_state == "Confirmed"
    assert res_low.risk_score >= 0.0

    # Verify engine directly separates ml_confidence, correlation_confidence, severity & state
    engine = RiskScoringEngine()
    r = engine.compute(
        severity="High",
        confirmation_state="Suspected",
        ml_confidence=0.88,
        suspicious_flow_count=5,
        evaluated_flow_count=20,
        rule_match_count=2,
        ioc_match_count=1,
        correlation_confidence=0.75,
        verified_evidence_count=3,
        total_evidence_count=4,
        missing_evidence_count=1,
    )
    assert 0.0 <= r.risk_score <= 100.0
    assert r.ml_confidence == 0.88
    assert r.correlation_confidence == 0.75
    assert r.confirmation_state == "Suspected"
    assert any("missing evidence gap" in n for n in r.uncertainty_notes)
    fp_res = engine.compute(severity="Low", confirmation_state="False Positive", ml_confidence=0.2)
    assert fp_res.confirmation_state == "False Positive"
    assert fp_res.risk_score < r.risk_score
    ranked = isolated_context.risk_service.prioritize_incidents()
    assert ranked[0]["incident_id"] == inc_high.id
    assert len(isolated_context.risk_service.get_risk_trends()) == 2


def test_phase10_4_asset_inventory_dedup_and_no_invented_identity(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify entity extraction deduplicates assets, marks private vs unknown honestly."""
    _seed_flows_and_prediction(isolated_context, tmp_path)
    from app.database.models.phase9 import ThreatIntelIOCRecord

    with isolated_context.database.session_scope() as session:
        session.add(
            ThreatIntelIOCRecord(
                ioc_type="domain",
                canonical_value="bad.example.invalid",
                severity="high",
                confidence=0.85,
                source_feed="analyst_curated",
            )
        )

    sync1 = isolated_context.asset_service.sync_inventory_from_telemetry(flow_limit=100)
    assert sync1["entities_created"] >= 3
    sync2 = isolated_context.asset_service.sync_inventory_from_telemetry(flow_limit=100)
    assert sync2["entities_created"] == 0
    assert sync2["entities_updated"] >= 3

    assets = isolated_context.asset_service.list_assets()
    by_name = {a.display_name: a for a in assets}
    assert by_name["192.168.10.20"].is_private_ip is True
    assert by_name["192.168.10.20"].is_unknown_asset is False
    assert by_name["198.51.100.77"].is_private_ip is False
    assert by_name["198.51.100.77"].is_unknown_asset is True
    assert "Unknown Ownership" in by_name["198.51.100.77"].ownership_note

    corrected = isolated_context.asset_service.correct_asset_annotation(
        by_name["198.51.100.77"].id,
        ownership_note="Lab Test Sinkhole",
        is_unknown_asset=False,
    )
    assert corrected is not None and corrected.analyst_corrected is True
    graph = isolated_context.asset_service.get_entity_graph_payload()
    assert len(graph["nodes"]) >= 2
    assert len(graph["edges"]) >= 1


def test_phase10_5_case_checklists_milestones_evidence_and_package_export(
    isolated_context: ApplicationContext,
) -> None:
    """Verify checklists, milestones, evidence review status, handoff, and redacted package."""
    inc = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Case Management Lifecycle Test",
            description="Investigating lateral probe with token=SECRET_VALUE_999",
            category="probe",
            severity="Medium",
            confirmation_state="Suspected",
            assigned_analyst="Analyst A",
        )
    )
    items = isolated_context.incident_service.ensure_default_checklist(
        target_type="incident", target_id=inc.id
    )
    assert len(items) == 5
    isolated_context.incident_service.update_checklist_item(
        items[0].id, status="completed", assigned_analyst="Analyst A", notes="Done"
    )
    ms = isolated_context.incident_service.add_milestone(
        target_type="incident",
        target_id=inc.id,
        milestone_type="handoff",
        title="Shift Handoff",
        detail="Checked token=[REDACTED] cleanly",
    )
    assert ms.id is not None

    from app.incidents.schemas import ManualEvidenceRequest

    isolated_context.incident_service.add_manual_evidence(
        inc.id,
        ManualEvidenceRequest(
            evidence_type="log_record",
            source_reference="auth.log:42",
            description="Repeated failed logins observed",
            payload={"count": 12},
        ),
    )
    ev_items = isolated_context.incident_service.get_incident_bundle(inc.id)["evidence_items"]
    assert ev_items
    updated_ev = isolated_context.incident_service.set_evidence_review_status(
        ev_items[0].id, review_status="verified", reviewer="Analyst B"
    )
    assert updated_ev is not None and updated_ev.review_status == "verified"

    pkg_info = isolated_context.incident_service.export_investigation_package(
        incident_id=inc.id, reports_dir=isolated_context.paths.reports_dir
    )
    pkg_path = Path(pkg_info["file_path"])
    assert pkg_path.exists()
    pkg_json = json.loads(pkg_path.read_text(encoding="utf-8"))
    assert pkg_json["package_schema"] == "aegis.case_package.v1"
    assert pkg_json["manifest_sha256"] == pkg_info["manifest_sha256"]
    assert len(pkg_json["checklist"]) == 5


def test_phase10_6_full_explainability_and_controlled_curation_non_retrain(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify full detection explainability & curation approval without altering models."""
    model_id, pred_id = _seed_flows_and_prediction(isolated_context, tmp_path)
    before_sha = isolated_context.database.get_trained_model(model_id).artifact_sha256

    isolated_context.rules_service.evaluate_stored_flows(limit=100, persist_matches=True)
    exp = isolated_context.ml_service.get_full_detection_explainability(pred_id)
    assert exp["prediction_id"] == pred_id
    assert "does not establish root causality" in exp["non_causal_warning"]
    assert exp["model_attribution"]["model_id"] == model_id

    isolated_context.ml_service.record_detection_feedback(
        prediction_id=pred_id,
        verdict="needs_investigation",
        notes="Hold for analyst confirmation",
    )
    sample = isolated_context.ml_service.queue_curation_sample(
        prediction_id=pred_id,
        proposed_label="Bot",
        analyst_verdict="needs_investigation",
    )
    assert sample.review_status == "pending_review"
    approved = isolated_context.ml_service.review_curation_sample(
        sample.id, review_status="approved_for_training", notes="Verified label"
    )
    assert approved is not None and approved.review_status == "approved_for_training"

    exported = isolated_context.ml_service.export_approved_curation_dataset()
    out_csv = Path(exported["file_path"])
    assert out_csv.exists()
    assert exported["exported_count"] == 1
    assert isolated_context.database.get_trained_model(model_id).artifact_sha256 == before_sha


def test_phase10_7_ui_integration_and_offline_resilience(
    isolated_context: ApplicationContext,
    qapp,
    tmp_path: Path,
) -> None:
    """Smoke-test all updated Phase 10 PySide6 Liquid Glass controls without errors."""
    del qapp
    _seed_flows_and_prediction(isolated_context, tmp_path)
    isolated_context.rules_service.evaluate_stored_flows(limit=100, persist_matches=True)
    isolated_context.asset_service.sync_inventory_from_telemetry(flow_limit=100)

    win = MainWindow(isolated_context)
    try:
        assert win.page_count() == 10
        assert win.navigate_to("command_center") is True
        cc = win._pages["command_center"]
        assert "Rules:" in cc._soc_kpi_lbl.text()

        assert win.navigate_to("network_monitor") is True
        nm = win._pages["network_monitor"]
        assert nm._tabs.count() == 4

        assert win.navigate_to("threat_detection") is True
        td = win._pages["threat_detection"]
        assert td._detail_tabs.count() == 5

        assert win.navigate_to("investigation_lab") is True
        il = win._pages["investigation_lab"]
        assert il._tabs.count() == 4
        il._on_sync_assets_clicked()

        assert win.navigate_to("incident_reports") is True
        ir = win._pages["incident_reports"]
        assert ir._detail_tabs.count() == 7
    finally:
        win.worker_coordinator.shutdown()
        win.close()
