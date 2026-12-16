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


def test_cp1252_webattack_and_trailing_blank_rows_handled_safely(tmp_path: Path) -> None:
    """Trailing all-NaN rows must not count as malicious, and cp1252 en-dash labels must decode."""
    csv_path = tmp_path / "web_attacks_cp1252.csv"
    # Build 2 valid rows (BENIGN + Web Attack – XSS in cp1252) + 3 trailing all-NaN lines
    row_benign = (
        "10.0.0.1,10.0.0.2,12345,80,6,1000,2,2,100,120,220000,4000,40,80,55,15,500,100,900,100,1,2,0,0,BENIGN\n"
    )
    row_xss = (
        "10.0.0.5,10.0.0.2,54321,80,6,2000,4,2,240,180,210000,3000,40,100,70,22,400,120,800,100,1,3,0,0,"
        "Web Attack \u2013 XSS\n"
    )
    header = (
        "Source IP,Destination IP,Source Port,Destination Port,Protocol,Flow Duration,"
        "Total Fwd Packets,Total Backward Packets,Total Length of Fwd Packets,"
        "Total Length of Bwd Packets,Flow Bytes/s,Flow Packets/s,Min Packet Length,"
        "Max Packet Length,Packet Length Mean,Packet Length Std,Flow IAT Mean,"
        "Flow IAT Std,Flow IAT Max,Flow IAT Min,SYN Flag Count,ACK Flag Count,"
        "FIN Flag Count,RST Flag Count,Label\n"
    )
    blank_row = "," * 24 + "\n"
    csv_path.write_bytes((header + row_benign + row_xss + blank_row * 3).encode("cp1252"))

    df, report = DatasetInspector().inspect_csv(csv_path, dataset_key_hint="cicids2017")
    assert report.normal_count == 1
    assert report.malicious_count == 1
    assert "<MISSING>" in report.class_distribution
    assert "Web Attack \u2013 XSS" in report.class_distribution

    norm = DatasetNormalizer().normalize(df, report, processed_dir=tmp_path / "processed")
    assert norm.rows_output == 2
    assert any(
        step["step"] == "blank_row_cleanup" and step["removed"] == 3
        for step in norm.normalization_log
    )
    out_df = pd.read_csv(norm.processed_file_path)
    assert len(out_df) == 2
    assert "UNKNOWN" not in set(out_df["aegis_normalized_label"])
