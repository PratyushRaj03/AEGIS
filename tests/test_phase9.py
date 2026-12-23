"""Phase 9 comprehensive unit, integration, migration, offline, security, and UI tests."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
import pytest

from app.agents.schemas import AgentInput
from app.core.application import ApplicationContext
from app.core.exceptions import AgentError
from app.database.database import DatabaseManager
from app.incidents.schemas import IncidentFromInvestigationRequest
from app.intel.feeds import classify_feed_ioc, parse_feed_payload
from app.ml.trainer import TrainingConfig
from app.orchestration.schemas import InvestigationRequest
from app.services.report_service import ReportService
from app.ui.main_window import MainWindow


def _write_synthetic_cicids_csv(
    path: Path, *, rows: int = 80, shift_scale: float = 1.0, src_prefix: str = "192.168.10"
) -> Path:
    rng = np.random.default_rng(42 if shift_scale == 1.0 else 99)
    records = []
    for idx in range(rows):
        is_attack = idx % 4 == 0
        scale = (18.0 if is_attack else 1.0) * shift_scale
        records.append(
            {
                "Flow ID": f"{src_prefix}.{(idx % 8) + 2}-10.0.0.50-{10000 + idx}-80-6",
                "Source IP": f"{src_prefix}.{(idx % 8) + 2}",
                "Source Port": 40000 + idx,
                "Destination IP": "10.0.0.50",
                "Destination Port": 80 if is_attack else 443,
                "Protocol": 6,
                "Timestamp": f"07/07/2017 10:{10 + (idx % 40):02d}:00",
                "Flow Duration": int(250_000 * scale + rng.integers(100, 5000)),
                "Total Fwd Packets": int((22 if is_attack else 4) * shift_scale),
                "Total Backward Packets": int((1 if is_attack else 4) * shift_scale),
                "Total Length of Fwd Packets": int((4800 if is_attack else 320) * shift_scale),
                "Total Length of Bwd Packets": int((60 if is_attack else 512) * shift_scale),
                "Flow Bytes/s": round(float(18000.0 * scale), 2),
                "Flow Packets/s": round(float(120.0 * scale), 2),
                "Min Packet Length": 40,
                "Max Packet Length": 900 if is_attack else 240,
                "Packet Length Mean": round(float(320.0 * shift_scale if is_attack else 110.0), 2),
                "Packet Length Std": 85.0 if is_attack else 22.0,
                "Flow IAT Mean": round(float(5000.0 / shift_scale), 2),
                "Flow IAT Std": 1200.0,
                "Flow IAT Max": 25000.0,
                "Flow IAT Min": 50.0,
                "SYN Flag Count": 4 if is_attack else 1,
                "ACK Flag Count": 1 if is_attack else 4,
                "FIN Flag Count": 0 if is_attack else 1,
                "RST Flag Count": 2 if is_attack else 0,
                "Label": "Bot" if is_attack else "BENIGN",
            }
        )
    pd.DataFrame(records).to_csv(path, index=False)
    return path


def _seed_sample_flows(
    db: DatabaseManager, count: int = 12, *, src_ip: str = "203.0.113.45"
) -> list[int]:
    job = db.create_processing_job(
        job_type="pcap_import", target_name="phase9.pcap", source_path="phase9.pcap"
    )
    now = datetime.now(UTC).timestamp()
    flows = []
    for i in range(count):
        flows.append(
            {
                "src_ip": src_ip if i % 2 == 0 else f"198.51.100.{10 + i}",
                "dst_ip": "10.0.0.50",
                "src_port": 41000 + i,
                "dst_port": 80,
                "protocol": "TCP",
                "first_seen": now + i * 2.0,
                "last_seen": now + i * 2.0 + 1.2,
                "duration_sec": 1.2,
                "fwd_packets": 15,
                "bwd_packets": 2,
                "fwd_bytes": 2400,
                "bwd_bytes": 128,
                "total_packets": 17,
                "total_bytes": 2528,
                "tcp_flags": "SYN:2,ACK:1",
                "pkt_size_min": 40.0,
                "pkt_size_max": 320.0,
                "pkt_size_mean": 148.0,
                "pkt_size_std": 45.0,
                "iat_min": 0.01,
                "iat_max": 0.25,
                "iat_mean": 0.08,
                "iat_std": 0.04,
            }
        )
    cap = db.save_capture_results(
        job_id=job.id,
        file_name="phase9.pcap",
        file_path="phase9.pcap",
        file_format="pcap",
        file_size_bytes=2048,
        sha256_hash="b" * 64,
        source_provenance="pcap_import",
        packets_total=200,
        packets_valid=200,
        packets_malformed=0,
        total_bytes=30000,
        flows=flows,
        feature_envelopes=[],
        telemetry_buckets=[],
    )
    return [f.id for f in db.list_network_flows(capture_id=cap.id, limit=50)]


def test_phase9_db_migration_upgrade_backup_and_rollback(tmp_path: Path) -> None:
    """Upgrading from Phase 7 creates backup snapshot and rollback preserves prior data."""
    db_file = tmp_path / "data" / "upgrade_test.db"
    db = DatabaseManager(db_file)
    db.initialize(workspace_name="Phase9Test", app_version="0.8.3")
    _seed_sample_flows(db, count=4)
    inc = db.create_incident(
        title="Historical Phase 7 Case",
        description="Must survive Phase 9 upgrade & rollback.",
        category="Historical",
        severity="High",
        status="New",
        confirmation_state="Suspected",
        assigned_analyst="Tester",
    )
    # Simulate an older Phase 7 DB header before reopening
    with db.engine.begin() as conn:
        conn.exec_driver_sql(
            "UPDATE app_metadata SET value = '7.0.0-phase7' WHERE key = 'schema_version'"
        )
    db.dispose()

    upgraded = DatabaseManager(db_file)
    upgraded.initialize(workspace_name="Phase9Test", app_version="0.9.0")
    try:
        meta = upgraded.get_metadata_map()
        assert meta["schema_version"] == DatabaseManager.SCHEMA_VERSION
        backups = list((tmp_path / "data" / "backups").glob("pre_upgrade_7.0.0-phase7_*.db"))
        assert len(backups) == 1
        assert len(upgraded.list_incidents(limit=10)) == 1
        assert upgraded.get_incident(inc.id).title == "Historical Phase 7 Case"

        upgraded.rollback_phase9_schema(target_version="7.0.0-phase7")
        assert upgraded.get_metadata_map()["schema_version"] == "7.0.0-phase7"
        assert len(upgraded.list_incidents(limit=10)) == 1
        with sqlite3.connect(db_file) as raw_conn:
            tbls = {
                r[0]
                for r in raw_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
        assert "threat_intel_iocs" not in tbls
        assert "incidents" in tbls
    finally:
        upgraded.dispose()


def test_phase9_ml_evaluation_calibration_drift_feedback_and_promotion(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Test Phase 9.1 evaluation, Platt calibration, IsolationForest safeguard, drift, feedback."""
    train_csv = _write_synthetic_cicids_csv(tmp_path / "train.csv", rows=96, shift_scale=1.0)
    shifted_csv = _write_synthetic_cicids_csv(
        tmp_path / "shifted.csv", rows=96, shift_scale=4.5, src_prefix="198.51.100"
    )
    imp_train = isolated_context.dataset_service.import_csv_dataset(train_csv)
    imp_shift = isolated_context.dataset_service.import_csv_dataset(shifted_csv)

    rf_summary = isolated_context.ml_service.train_from_dataset_import(
        imp_train["import_id"],
        TrainingConfig(
            model_name="phase9_rf",
            algorithm="random_forest",
            n_estimators=15,
            max_depth=6,
            random_seed=42,
        ),
        set_active=True,
    )
    iso_summary = isolated_context.ml_service.train_from_dataset_import(
        imp_train["import_id"],
        TrainingConfig(
            model_name="phase9_iso",
            model_type="anomaly_detection",
            algorithm="isolation_forest",
            n_estimators=15,
            random_seed=42,
        ),
        set_active=False,
    )

    rf_eval = isolated_context.ml_service.evaluate_model_on_dataset_advanced(
        model_id=rf_summary["model_id"],
        dataset_import_id=imp_shift["import_id"],
        custom_threshold=0.40,
        apply_platt_calibration=True,
    )
    assert rf_eval["calibrated_used"] is True
    assert rf_eval["calibration_method"] == "platt_sigmoid_disjoint_holdout"
    assert rf_eval["leakage_audit"]["calibration_holdout_disjoint"] is True
    assert rf_eval["leakage_audit"]["calibration_slice_count"] > 0
    assert rf_eval["sample_count"] == rf_eval["leakage_audit"]["evaluated_holdout_count"]
    assert rf_eval["sample_count"] < 96
    assert rf_eval["decision_threshold"] == 0.40
    assert rf_eval["metrics"]["brier_score"] is not None
    assert rf_eval["drift_summary"]["drift_status"] in {
        "moderate_shift",
        "significant_drift",
    }
    assert rf_eval["leakage_audit"]["leakage_passed"] is True
    assert "raw_score" in rf_eval["score_samples"][0]

    # IsolationForest never represents anomaly scores as calibrated probabilities
    iso_eval = isolated_context.ml_service.evaluate_model_on_dataset_advanced(
        model_id=iso_summary["model_id"],
        dataset_import_id=imp_shift["import_id"],
        apply_platt_calibration=True,
    )
    assert iso_eval["calibrated_used"] is False
    assert iso_eval["calibration_method"] == "unsupported_anomaly_score"
    assert iso_eval["metrics"]["score_semantics"] == "uncalibrated_anomaly_score"

    bench = isolated_context.ml_service.benchmark_all_models_on_dataset(
        dataset_import_id=imp_shift["import_id"]
    )
    assert bench["evaluated_count"] == 2

    # Explicit analyst promotion governance
    promoted = isolated_context.ml_service.promote_model(
        rf_summary["model_id"], stage="production", set_active=True
    )
    assert promoted["promotion_stage"] == "production"

    # Analyst feedback persistence on real FlowPrediction
    flow_ids = _seed_sample_flows(isolated_context.database, count=6)
    isolated_context.ml_service.evaluate_network_flows(
        rf_summary["model_id"], flow_ids=flow_ids
    )
    preds = isolated_context.ml_service.query_detections(limit=10)["rows"]
    assert preds
    fb = isolated_context.ml_service.record_detection_feedback(
        prediction_id=preds[0]["prediction_id"],
        verdict="false_positive",
        notes="Confirmed authorized scanner host",
    )
    assert fb.verdict == "false_positive"
    assert isolated_context.ml_service.get_detection_feedback_summary()["false_positive"] == 1


def test_phase9_threat_intel_feeds_dedup_malicious_and_offline_resilience(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Test Phase 9.2 public feed parsers, dedup cache, offline expiry, malicious/network errors."""
    assert classify_feed_ioc("CVE-2024-3094") == ("cve", "cve-2024-3094")
    assert classify_feed_ioc("javascript:alert(1)") is None
    assert classify_feed_ioc("http://user:pass@evil.example/a") is None

    kev_doc = {
        "vulnerabilities": [
            {
                "cveID": "CVE-2024-9999",
                "vendorProject": "Acme",
                "product": "EdgeGW",
                "vulnerabilityName": "Auth Bypass",
                "knownRansomwareCampaignUse": "Known",
            }
        ]
    }
    kev_file = tmp_path / "kev.json"
    kev_file.write_text(json.dumps(kev_doc), encoding="utf-8")
    r_kev = isolated_context.threat_intel_service.ingest_local_feed_snapshot("cisa_kev", kev_file)
    assert r_kev["inserted"] == 1

    urlhaus_csv = tmp_path / "urlhaus.csv"
    urlhaus_csv.write_text(
        '# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n'
        '1,2026-01-01,http://203.0.113.45/dropper.exe,online,2026-01-01,malware,mirai,u,r\n',
        encoding="utf-8",
    )
    isolated_context.threat_intel_service.ingest_local_feed_snapshot("urlhaus_recent", urlhaus_csv)

    feodo_json = tmp_path / "feodo.json"
    feodo_payload = [
        {"ip_address": "203.0.113.45", "port": 443, "status": "online", "malware": "Pikabot"}
    ]
    feodo_json.write_text(json.dumps(feodo_payload), encoding="utf-8")
    isolated_context.threat_intel_service.ingest_local_feed_snapshot("feodo_tracker", feodo_json)

    tf_json = tmp_path / "threatfox.json"
    tf_json.write_text(
        json.dumps(
            {
                "data": [
                    {
                        "ioc": "203.0.113.45:443",
                        "threat_type": "botnet_cc",
                        "malware_printable": "Pikabot",
                        "confidence_level": 88,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    isolated_context.threat_intel_service.ingest_local_feed_snapshot("threatfox_recent", tf_json)

    # Deduplication preserves multi-source provenance & cached offline search
    hits = isolated_context.threat_intel_service.search_cached_iocs(
        query="203.0.113.45", ioc_type="ipv4"
    )
    assert len(hits) == 1
    assert set(hits[0]["sources"]) >= {"threatfox_recent", "feodo_tracker"}

    # Malicious NUL payload blocked
    with pytest.raises(AgentError):
        parse_feed_payload("cisa_kev", b'{"a": "\x00"}')

    # Un-opted external download blocked strictly
    with pytest.raises(AgentError):
        isolated_context.threat_intel_service.update_public_feed("cisa_kev", opt_in_external=False)

    # Network failure on opted-in update preserves existing cached IOCs
    with (
        patch("app.intel.feeds.open_http_no_redirect", side_effect=OSError("offline simulated")),
        pytest.raises(AgentError),
    ):
        isolated_context.threat_intel_service.update_public_feed(
            "feodo_tracker", opt_in_external=True
        )
    assert (
        len(
            isolated_context.threat_intel_service.search_cached_iocs(
                query="203.0.113.45", ioc_type="ipv4"
            )
        )
        == 1
    )

    # Expired IOCs purge cleanly
    with isolated_context.database.session_scope() as session:
        from sqlalchemy import select

        from app.database.models.phase9 import ThreatIntelIOCRecord

        row = session.scalar(
            select(ThreatIntelIOCRecord).where(
                ThreatIntelIOCRecord.canonical_value == "cve-2024-9999"
            )
        )
        row.expires_at = datetime.now(UTC) - timedelta(seconds=10)
    assert len(isolated_context.threat_intel_service.search_cached_iocs(query="cve-2024-9999")) == 0


def test_phase9_correlation_agents_blackboard_and_incident_export(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Test Phase 9.3 correlation rules, 9.4 shared blackboard, and PDF/JSON exports."""
    csv_path = _write_synthetic_cicids_csv(tmp_path / "corr_ds.csv", rows=64)
    imp = isolated_context.dataset_service.import_csv_dataset(csv_path)
    model_info = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(model_name="phase9_corr_rf", n_estimators=12, random_seed=42),
        set_active=True,
    )
    _seed_sample_flows(isolated_context.database, count=8, src_ip="203.0.113.45")
    isolated_context.database.record_system_event(
        level="ERROR",
        source="test.firewall",
        title="Repeated outbound connection failure to 203.0.113.45",
        detail="Simulated security warning near telemetry window",
        is_demo=False,
    )

    # Seed ThreatFox IOC matching flow endpoint 203.0.113.45
    tf_file = tmp_path / "threatfox.json"
    tf_file.write_text(
        json.dumps(
            {
                "data": [
                    {
                        "ioc": "203.0.113.45:443",
                        "threat_type": "botnet_cc",
                        "malware_printable": "AsyncRAT",
                        "confidence_level": 92,
                        "tags": ["rat"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    isolated_context.threat_intel_service.ingest_local_feed_snapshot("threatfox_recent", tf_file)

    # Run coordinated LangGraph investigation with ML, correlation, and blackboard
    inv_res = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Phase 9 Full Intelligence Investigation",
            model_id=model_info["model_id"],
            flow_limit=100,
        )
    )
    assert inv_res["result"]["status"] == "completed"
    inv_rec = isolated_context.orchestration_service.get_investigation(inv_res["investigation_id"])
    assert inv_rec is not None

    # Correlation persisted cleanly with non-causal disclaimer
    corr_runs = isolated_context.correlation_service.list_runs(limit=5)
    assert corr_runs
    links = isolated_context.correlation_service.list_links(correlation_run_id=corr_runs[0].id)
    assert any(lnk.primary_indicator == "203.0.113.45" for lnk in links)
    assert all("without independent analyst verification" in lnk.causal_disclaimer for lnk in links)

    # Convert investigation into Incident -> must start as Suspected & export PDF/JSON cleanly
    inc_out = isolated_context.incident_service.create_from_investigation(
        IncidentFromInvestigationRequest(investigation_id=inv_rec.id)
    )
    inc = inc_out["incident"]
    assert inc.confirmation_state == "Suspected"
    pdf_out = isolated_context.report_service.export_report(inc.id, "PDF")
    json_out = isolated_context.report_service.export_report(inc.id, "JSON")
    assert ReportService.verify_report_file_sha256(
        pdf_out["file_path"], pdf_out["sha256_hash"], allowed_dir=isolated_context.paths.reports_dir
    )
    assert ReportService.verify_report_file_sha256(
        json_out["file_path"],
        json_out["sha256_hash"],
        allowed_dir=isolated_context.paths.reports_dir,
    )

    # Direct ThreatIntelligenceAgent must match cached SQLite ThreatFox IOC offline
    ti_res = isolated_context.agent_service.run_agent(
        AgentInput(
            agent_id="threat_intelligence",
            parameters={"indicators": ["203.0.113.45"], "include_flow_endpoints": False},
        )
    )
    assert any(f["category"] == "verified_threat_intel_hit" for f in ti_res["result"]["findings"])


def test_phase9_ui_workbenches_render_and_interact_safely(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify Phase 9.5 UI tabs, graph canvas, feedback controls, and 10 modules cleanly."""
    window = MainWindow(isolated_context)
    try:
        assert window.page_count() == 10
        for key in (
            "threat_detection",
            "model_laboratory",
            "threat_intelligence",
            "investigation_lab",
            "incident_reports",
        ):
            assert window.navigate_to(key) is True

        # Ensure public feeds populated in ThreatIntelligencePage table
        ti_page = window._pages["threat_intelligence"]
        ti_page._reload_feeds_and_cache()
        assert ti_page._feeds_table.rowCount() == 4

        # Ensure ModelLaboratoryPage Benchmark & Drift tab present
        ml_page = window._pages["model_laboratory"]
        assert ml_page._tabs.count() == 7

        # Ensure InvestigationLabPage relationship graph renders without error
        lab_page = window._pages["investigation_lab"]
        assert lab_page._tabs.count() == 4
        lab_page._rel_graph.set_graph(
            [{"id": "inv_demo", "label": "inv_demo", "kind": "investigation", "center": True}],
            [],
        )
        qapp.processEvents()
    finally:
        window.close()


def test_phase9_audit_sliding_window_dense_burst_correlation() -> None:
    """Sliding window must locate dense bursts even when separated from an earlier outlier."""
    from app.correlation.engine import CorrelationEngine, NormalizedSecurityEvent

    events = [
        NormalizedSecurityEvent(
            event_uid="e0",
            source_type="pcap_flow",
            source_ref="flow#0",
            source_hash="h0",
            timestamp_epoch=100.0,
            timestamp_iso="2026-01-01T00:01:40+00:00",
            src_ip="203.0.113.77",
            dst_ip="10.0.0.50",
            protocol="TCP",
            indicators=("203.0.113.77",),
            ml_predicted_class="ATTACK",
            ml_confidence=0.85,
            summary="Early outlier flow",
        ),
        NormalizedSecurityEvent(
            event_uid="e1",
            source_type="pcap_flow",
            source_ref="flow#1",
            source_hash="h1",
            timestamp_epoch=5000.0,
            timestamp_iso="2026-01-01T01:23:20+00:00",
            src_ip="203.0.113.77",
            dst_ip="10.0.0.50",
            protocol="TCP",
            indicators=("203.0.113.77",),
            ml_predicted_class="ATTACK",
            ml_confidence=0.90,
            summary="Burst event 1",
        ),
        NormalizedSecurityEvent(
            event_uid="e2",
            source_type="pcap_flow",
            source_ref="flow#2",
            source_hash="h2",
            timestamp_epoch=5010.0,
            timestamp_iso="2026-01-01T01:23:30+00:00",
            src_ip="203.0.113.77",
            dst_ip="10.0.0.50",
            protocol="TCP",
            indicators=("203.0.113.77",),
            ml_predicted_class="ATTACK",
            ml_confidence=0.92,
            summary="Burst event 2",
        ),
    ]
    out = CorrelationEngine().correlate(events, window_sec=60)
    rep_clusters = [
        c
        for c in out["clusters"]
        if c["rule_id"] == "RULE_REPEATED_SUSPICIOUS_ENDPOINT"
        and c["primary_indicator"] == "203.0.113.77"
    ]
    assert len(rep_clusters) == 1
    assert rep_clusters[0]["event_count"] == 2
