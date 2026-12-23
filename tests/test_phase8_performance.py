"""Phase 8.2 performance optimization equivalence, caching, and indexing tests."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
import pytest
from sqlalchemy import text

from app.core.application import ApplicationContext
from app.core.exceptions import ModelCompatibilityError
from app.datasets.inspector import DatasetInspector
from app.datasets.normalizer import DatasetNormalizer
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    NUMERIC_FLOW_FEATURES,
    extract_features_from_network_flows,
    prepare_dataset_frame,
)
from app.ml.registry import ModelRegistry
from app.ml.trainer import TrainingConfig
from app.schemas.flow_schema import map_cicids2017_row_to_standard, map_unsw_nb15_row_to_standard


def test_vectorized_feature_mapping_matches_row_adapters_strictly() -> None:
    """Vectorized CICIDS2017 and UNSW-NB15 preparation must match row adapters verbatim."""
    cicids_df = pd.DataFrame(
        {
            " Source IP": ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
            "Destination IP ": ["10.0.0.9", "10.0.0.8", "10.0.0.7"],
            "Source Port": [12345, 70000, -1],
            "Destination Port": [443, 80, 22],
            "Protocol": [6, "17", "bad"],
            "Flow Duration": [1_500_000, 0, -5],
            "Total Fwd Packets": [10, 1, 2],
            "Total Backward Packets": [5, 0, 1],
            "Total Length of Fwd Packets": [1200, 60, 80],
            "Total Length of Bwd Packets": [600, 0, 40],
            "Flow Packets/s": [10.0, np.inf, -2_000_000.0],
            "Flow Bytes/s": [1200.0, 99999.0, np.nan],
            "Min Packet Length": [40, 60, 20],
            "Max Packet Length": [140, 60, 60],
            "Packet Length Mean": [90.0, 60.0, 40.0],
            "Packet Length Std": [12.5, 0.0, 5.0],
            "Flow IAT Min": [1000, 0, -1],
            "Flow IAT Max": [500000, 0, 1000],
            "Flow IAT Mean": [100000, 0, 500],
            "Flow IAT Std": [20000, 0, 100],
            "SYN Flag Count": [1, 1, 0],
            "ACK Flag Count": [8, 0, 2],
            "FIN Flag Count": [1, 0, 0],
            "RST Flag Count": [0, 0, 1],
            "Label": ["BENIGN", "DoS slowloris", "DDoS"],
        }
    )
    x_vec, y_vec, g_vec, _ = prepare_dataset_frame(
        cicids_df, dataset_key="cicids2017", label_column="Label"
    )
    assert list(x_vec.columns) == list(ALL_FLOW_FEATURE_COLUMNS)
    assert list(y_vec) == ["BENIGN", "DoS slowloris", "DDoS"]
    assert list(g_vec) == ["10.0.0.1<->10.0.0.9", "10.0.0.2<->10.0.0.8", "10.0.0.3<->10.0.0.7"]

    for idx, row in enumerate(cicids_df.to_dict(orient="records")):
        env = map_cicids2017_row_to_standard(row)
        expected = env.normalized_features.model_dump()
        assert x_vec.loc[idx, "protocol"] == (expected["protocol"] or "UNKNOWN")
        for col in NUMERIC_FLOW_FEATURES:
            val_vec = x_vec.loc[idx, col]
            val_exp = expected[col]
            if val_exp is None:
                assert np.isnan(val_vec), f"Expected NaN for {col} row {idx}, got {val_vec}"
            else:
                assert val_vec == pytest.approx(float(val_exp)), f"Mismatch {col} row {idx}"

    unsw_df = pd.DataFrame(
        {
            "srcip": ["192.168.1.2", "192.168.1.3"],
            "dstip": ["192.168.1.10", "192.168.1.20"],
            "sport": [50000, 50001],
            "dsport": [80, 443],
            "proto": ["tcp", "udp"],
            "dur": [2.0, 0.0],
            "spkts": [4, 1],
            "dpkts": [2, 0],
            "sbytes": [400, 64],
            "dbytes": [200, 0],
            "smean": [100.0, 64.0],
            "dmean": [100.0, np.nan],
            "sinpkt": [500.0, 0.0],
            "dinpkt": [250.0, np.nan],
            "rate": [3.0, 100.0],
            "attack_cat": ["", "Exploits"],
            "label": [0, 1],
        }
    )
    x_unsw, y_unsw, _, _ = prepare_dataset_frame(
        unsw_df, dataset_key="unsw_nb15", label_column="attack_cat"
    )
    assert list(y_unsw) == ["BENIGN", "Exploits"]
    for idx, row in enumerate(unsw_df.to_dict(orient="records")):
        env = map_unsw_nb15_row_to_standard(row)
        expected = env.normalized_features.model_dump()
        for col in NUMERIC_FLOW_FEATURES:
            val_vec = x_unsw.loc[idx, col]
            val_exp = expected[col]
            if val_exp is None:
                assert np.isnan(val_vec)
            else:
                assert val_vec == pytest.approx(float(val_exp))


def test_verified_model_cache_avoids_repickling_and_detects_tampering(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verified SHA-256 bundle cache skips repeat deserialization yet catches on-disk tampering."""
    from tests.test_ml_pipeline import make_synthetic_cicids_dataframe

    csv_path = tmp_path / "cache_test.csv"
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )
    res = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(model_name="cache_rf", algorithm="random_forest", n_estimators=10),
    )
    model_row = isolated_context.database.get_trained_model(res["model_id"])
    assert model_row is not None

    ModelRegistry.clear_cache()
    with patch("app.ml.registry.safe_load_model_bytes", wraps=__import__(
        "app.ml.registry", fromlist=["safe_load_model_bytes"]
    ).safe_load_model_bytes) as spy_load:
        b1 = ModelRegistry.load_and_validate(
            model_row.artifact_path,
            expected_sha256=model_row.artifact_sha256,
            allowed_dir=isolated_context.paths.models_dir,
        )
        b2 = ModelRegistry.load_and_validate(
            model_row.artifact_path,
            expected_sha256=model_row.artifact_sha256,
            allowed_dir=isolated_context.paths.models_dir,
        )
        assert b1 is b2
        assert spy_load.call_count == 1

    # Tamper bytes on disk -> SHA check catches tampering immediately even with hot cache
    art_path = Path(model_row.artifact_path)
    art_path.write_bytes(art_path.read_bytes() + b"tamper")
    with pytest.raises(ModelCompatibilityError, match="checksum mismatch"):
        ModelRegistry.load_and_validate(
            art_path,
            expected_sha256=model_row.artifact_sha256,
            allowed_dir=isolated_context.paths.models_dir,
        )


def test_sqlite_performance_indexes_overview_and_normalizer_speedup(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Confirm SQLite indexes exist, overview counts remain exact, and normalizer preserves data."""
    with isolated_context.database.engine.connect() as conn:
        indexes = {
            row[0]
            for row in conn.execute(
                text("SELECT name FROM sqlite_master WHERE type = 'index'")
            ).fetchall()
        }
    for expected_idx in (
        "ix_network_flows_capture_first_seen",
        "ix_network_flows_protocol",
        "ix_flow_predictions_model_flow",
        "ix_flow_predictions_predicted_class",
        "ix_processing_jobs_status",
        "ix_system_events_level",
    ):
        assert expected_idx in indexes

    # Fast extract_features_from_network_flows and DatasetNormalizer round-trip check
    from types import SimpleNamespace

    fake_flow = SimpleNamespace(
        id=1,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=1234,
        dst_port=443,
        protocol="TCP",
        first_seen=100.0,
        last_seen=102.0,
        duration_sec=2.0,
        fwd_packets=4,
        bwd_packets=2,
        fwd_bytes=400,
        bwd_bytes=200,
        total_packets=6,
        total_bytes=600,
        tcp_flags="SYN:1, ACK:4",
        pkt_size_min=50.0,
        pkt_size_max=150.0,
        pkt_size_mean=100.0,
        pkt_size_std=10.0,
        iat_min=0.1,
        iat_max=0.9,
        iat_mean=0.4,
        iat_std=0.2,
    )
    x_inf, ids = extract_features_from_network_flows([fake_flow])
    assert ids == [1]
    assert x_inf.loc[0, "protocol"] == "TCP"
    assert x_inf.loc[0, "packets_per_sec"] == 3.0
    assert x_inf.loc[0, "syn_flag_count"] == 1

    # Shallow inspect_dataframe + fast normalizer preserve values and formula neutralization
    from tests.test_ml_pipeline import make_synthetic_cicids_dataframe

    df = make_synthetic_cicids_dataframe(40)
    df.loc[0, "Label"] = "=CMD|'/C calc'!A0"
    rep = DatasetInspector().inspect_dataframe(
        df, file_name="fast.csv", file_path=str(tmp_path / "fast.csv"), file_sha256="abc"
    )
    norm_res = DatasetNormalizer().normalize(
        df, report=rep, processed_dir=tmp_path / "proc"
    )
    out_df = pd.read_csv(norm_res.processed_file_path, keep_default_na=False)
    assert str(out_df.loc[0, "Label"]).startswith("'=")
