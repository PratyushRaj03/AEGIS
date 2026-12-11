"""Tests for CSV dataset inspection, imbalance analysis, normalization, and feature mapping."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest

from app.core.exceptions import DatasetError
from app.datasets.inspector import DatasetInspector
from app.datasets.normalizer import DatasetNormalizer
from app.schemas.flow_schema import map_cicids2017_row_to_standard, map_unsw_nb15_row_to_standard


def _write_synthetic_cicids_csv(path: Path) -> None:
    # Includes CICIDS2017-style leading spaces, inf, missing value, duplicate row, and imbalance
    rows = [
        {
            " Source IP": "192.168.10.5",
            " Destination IP": "172.16.0.1",
            " Source Port": 52100,
            " Destination Port": 80,
            " Protocol": 6,
            " Flow Duration": 250000,
            " Total Fwd Packets": 4,
            " Total Backward Packets": 3,
            " Total Length of Fwd Packets": 320,
            " Total Length of Bwd Packets": 480,
            " Flow Bytes/s": 3200.0,
            " Flow Packets/s": 28.0,
            " Min Packet Length": 40.0,
            " Max Packet Length": 200.0,
            " Packet Length Mean": 114.28,
            " Packet Length Std": 45.1,
            " Flow IAT Mean": 41666.0,
            " Flow IAT Std": 12000.0,
            " Flow IAT Max": 90000.0,
            " Flow IAT Min": 1000.0,
            " SYN Flag Count": 1,
            " ACK Flag Count": 6,
            " FIN Flag Count": 1,
            " RST Flag Count": 0,
            " Label": "BENIGN",
        },
    ] * 20
    # Add 1 duplicate + 1 inf/NaN + 1 minority DDoS attack row
    rows.append(
        {
            **rows[0],
            " Flow Bytes/s": float("inf"),
            " Packet Length Mean": None,
            " Label": "DDoS",
        }
    )
    pd.DataFrame(rows).to_csv(path, index=False)


def _write_synthetic_unsw_csv(path: Path) -> None:
    rows = [
        {
            "srcip": "10.1.1.2",
            "dstip": "10.1.1.9",
            "sport": 4444,
            "dsport": 22,
            "dur": 1.5,
            "proto": "tcp",
            "service": "ssh",
            "state": "FIN",
            "spkts": 10,
            "dpkts": 8,
            "sbytes": 1200,
            "dbytes": 960,
            "rate": 12.0,
            "smean": 120.0,
            "dmean": 120.0,
            "sinpkt": 100.0,
            "dinpkt": 120.0,
            "attack_cat": "Normal",
            "label": 0,
        },
        {
            "srcip": "10.1.1.99",
            "dstip": "10.1.1.9",
            "sport": 5555,
            "dsport": 445,
            "dur": 0.4,
            "proto": "udp",
            "service": "-",
            "state": "INT",
            "spkts": 3,
            "dpkts": 0,
            "sbytes": 300,
            "dbytes": 0,
            "rate": 7.5,
            "smean": 100.0,
            "dmean": 0.0,
            "sinpkt": 50.0,
            "dinpkt": 0.0,
            "attack_cat": "Exploits",
            "label": 1,
        },
    ]
    pd.DataFrame(rows).to_csv(path, index=False)


def test_cicids_inspection_detects_missing_inf_duplicates_and_imbalance(tmp_path: Path) -> None:
    """Inspector must detect missing values, infinities, duplicates, and minority classes."""
    csv_path = tmp_path / "cicids_sample.csv"
    _write_synthetic_cicids_csv(csv_path)

    inspector = DatasetInspector()
    df, report = inspector.inspect_csv(csv_path)

    assert report.dataset_key == "cicids2017"
    assert report.total_rows == 21
    assert report.duplicate_rows_count == 19
    assert report.total_missing_values >= 1
    assert report.infinite_values_per_column["Flow Bytes/s"] == 1
    assert report.label_column == "Label"
    assert report.normal_count == 20
    assert report.malicious_count == 1
    assert report.imbalance_ratio == 20.0
    assert "DDoS" in report.highly_imbalanced_classes

    normalizer = DatasetNormalizer()
    norm = normalizer.normalize(df, report, processed_dir=tmp_path / "processed")
    assert Path(norm.processed_file_path).exists()
    assert norm.duplicates_removed == 19
    assert norm.infinite_values_replaced == 1
    assert norm.missing_values_imputed >= 1
    assert norm.rows_output == 2
    # Raw CSV remains untouched
    assert len(pd.read_csv(csv_path)) == 21


def test_feature_mapping_separates_labels_for_cicids_and_unsw(tmp_path: Path) -> None:
    """StandardFlowFeatures must isolate ground-truth labels and map available fields honestly."""
    cicids_csv = tmp_path / "cicids.csv"
    unsw_csv = tmp_path / "unsw.csv"
    _write_synthetic_cicids_csv(cicids_csv)
    _write_synthetic_unsw_csv(unsw_csv)

    cicids_row = pd.read_csv(cicids_csv).iloc[0].to_dict()
    c_env = map_cicids2017_row_to_standard(cicids_row)
    assert c_env.ground_truth_label == "BENIGN"
    assert "Label" not in c_env.normalized_features.model_dump()
    assert c_env.normalized_features.protocol == "TCP"
    assert c_env.normalized_features.duration_sec == pytest.approx(0.25)

    unsw_row = pd.read_csv(unsw_csv).iloc[1].to_dict()
    u_env = map_unsw_nb15_row_to_standard(unsw_row)
    assert u_env.ground_truth_label == "Exploits"
    assert "attack_cat" not in u_env.normalized_features.model_dump()
    assert u_env.normalized_features.protocol == "UDP"
    assert u_env.normalized_features.syn_flag_count is None
    assert "syn_flag_count" in u_env.metadata.missing_fields


def test_inspector_rejects_empty_or_invalid_csv(tmp_path: Path) -> None:
    """Empty or non-CSV files must raise DatasetError."""
    empty_csv = tmp_path / "empty.csv"
    empty_csv.write_text("", encoding="utf-8")
    with pytest.raises(DatasetError):
        DatasetInspector().inspect_csv(empty_csv)
