"""Tests for SQLite database initialization, metadata persistence, and events."""

from __future__ import annotations

from pathlib import Path

from app.database.database import DatabaseManager


def test_database_initializes_metadata_and_health(tmp_path: Path) -> None:
    """DatabaseManager should create schema, seed metadata, and pass health checks."""
    db_file = tmp_path / "data" / "aegis_test.db"
    manager = DatabaseManager(db_file)
    try:
        manager.initialize(workspace_name="Test SOC", app_version="0.1.0")
        assert manager.health_check() is True

        metadata = manager.get_metadata_map()
        assert metadata["schema_version"] == DatabaseManager.SCHEMA_VERSION
        assert metadata["active_workspace"] == "Test SOC"
        assert metadata["app_version"] == "0.1.0"
    finally:
        manager.dispose()


def test_database_records_and_fetches_system_events(tmp_path: Path) -> None:
    """System events must persist with explicit is_demo provenance tracking."""
    db_file = tmp_path / "data" / "aegis_events.db"
    manager = DatabaseManager(db_file)
    try:
        manager.initialize(workspace_name="Test SOC", app_version="0.1.0")
        manager.record_system_event(
            level="INFO",
            source="test.suite",
            title="Real Diagnostic Event",
            detail="Verified SQLite persistence.",
            is_demo=False,
        )
        events = manager.fetch_recent_events(limit=5)
        assert len(events) == 1
        assert events[0].title == "Real Diagnostic Event"
        assert events[0].is_demo is False
    finally:
        manager.dispose()


def test_database_seeds_dataset_catalog_and_persists_flows_and_imports(tmp_path: Path) -> None:
    """DatabaseManager persists capture flows, telemetry buckets, and dataset imports."""
    db_file = tmp_path / "data" / "aegis_phase2.db"
    manager = DatabaseManager(db_file)
    try:
        manager.initialize(workspace_name="Test SOC", app_version="0.2.0")
        catalog = manager.list_dataset_metadata()
        keys = {item.dataset_key for item in catalog}
        assert {"cicids2017", "unsw_nb15"}.issubset(keys)

        job = manager.create_processing_job(
            job_type="pcap_import",
            target_name="sample.pcap",
            source_path="/tmp/sample.pcap",
        )
        capture = manager.save_capture_results(
            job_id=job.id,
            file_name="sample.pcap",
            file_path="/tmp/sample.pcap",
            file_format="pcap",
            file_size_bytes=512,
            sha256_hash="a" * 64,
            source_provenance="pcap_import",
            packets_total=4,
            packets_valid=4,
            packets_malformed=0,
            total_bytes=400,
            flows=[
                {
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "src_port": 12345,
                    "dst_port": 443,
                    "protocol": "TCP",
                    "first_seen": 1000.0,
                    "last_seen": 1001.5,
                    "duration_sec": 1.5,
                    "fwd_packets": 2,
                    "bwd_packets": 2,
                    "fwd_bytes": 200,
                    "bwd_bytes": 200,
                    "total_packets": 4,
                    "total_bytes": 400,
                    "tcp_flags": "SYN:1,ACK:3",
                    "pkt_size_min": 60.0,
                    "pkt_size_max": 140.0,
                    "pkt_size_mean": 100.0,
                    "pkt_size_std": 20.0,
                    "iat_min": 0.2,
                    "iat_max": 0.8,
                    "iat_mean": 0.5,
                    "iat_std": 0.2,
                }
            ],
            feature_envelopes=[
                {
                    "schema_version": "aegis.flow.v1",
                    "source_type": "pcap_flow",
                    "raw_features": {"protocol": "TCP"},
                    "normalized_features": {"protocol": "TCP", "total_packets": 4},
                    "metadata": {"source_type": "pcap_flow"},
                    "ground_truth_label": None,
                }
            ],
            telemetry_buckets=[
                {
                    "bucket_epoch": 1000.0,
                    "bucket_width_sec": 1.0,
                    "packet_count": 4,
                    "byte_count": 400,
                    "flow_count": 1,
                    "tcp_count": 1,
                    "udp_count": 0,
                    "other_count": 0,
                }
            ],
        )
        assert capture.flows_extracted == 1

        overview = manager.get_network_overview()
        assert overview["total_packets"] == 4
        assert overview["total_flows"] == 1
        assert overview["tcp_flows"] == 1

        flows = manager.query_flows(search_text="10.0.0.1", protocol="TCP")
        assert len(flows) == 1
        flow, feat = manager.get_flow_with_feature(flows[0].id)
        assert flow is not None and feat is not None
        assert feat.ground_truth_label is None

        buckets = manager.get_telemetry_buckets(capture.id)
        assert len(buckets) == 1
        endpoints = manager.get_top_endpoints()
        assert endpoints["sources"][0][0] == "10.0.0.1"

        imp = manager.save_dataset_import(
            dataset_key="cicids2017",
            job_id=None,
            file_name="mini.csv",
            raw_file_path="/tmp/mini.csv",
            processed_file_path="/tmp/mini_norm.csv",
            file_sha256="b" * 64,
            processing_status="normalized",
            total_rows=10,
            total_columns=5,
            missing_values_count=1,
            duplicate_rows_count=0,
            label_column="Label",
            imbalance_ratio=9.0,
            original_schema=["Flow Duration", "Label"],
            inspection_summary={"normal_count": 9, "malicious_count": 1},
            normalization_log=[{"step": "missing_value_imputation", "detail": "1 cell"}],
        )
        assert imp.id > 0
        assert len(manager.list_dataset_imports()) == 1
    finally:
        manager.dispose()
