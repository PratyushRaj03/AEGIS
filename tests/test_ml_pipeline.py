"""Unit tests for Phase 3 ML preprocessing, leakage prevention, training, and registry."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from pydantic import ValidationError

from app.core.exceptions import DataLeakageError, MLError, ModelCompatibilityError
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    assert_no_forbidden_features,
    prepare_dataset_frame,
    validate_schema_compatibility,
)
from app.ml.registry import ModelRegistry, predict_with_bundle
from app.ml.splitting import LeakageSafeSplitter
from app.ml.trainer import TrainingConfig, train_ml_pipeline
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION, StandardFlowFeatures


def make_synthetic_cicids_dataframe(rows_per_class: int = 36) -> pd.DataFrame:
    """Build deterministic synthetic CICIDS2017-shaped records for unit testing only."""
    rng = np.random.default_rng(42)
    records = []
    for idx in range(rows_per_class):
        src_host = f"192.168.10.{(idx % 8) + 10}"
        dst_host = f"172.16.0.{(idx % 4) + 1}"
        records.append(
            {
                "Source IP": src_host,
                "Destination IP": dst_host,
                "Source Port": int(40000 + idx),
                "Destination Port": 443,
                "Protocol": 6,
                "Flow Duration": int(200_000 + rng.integers(5_000, 60_000)),
                "Total Fwd Packets": int(rng.integers(4, 12)),
                "Total Backward Packets": int(rng.integers(4, 12)),
                "Total Length of Fwd Packets": int(rng.integers(300, 900)),
                "Total Length of Bwd Packets": int(rng.integers(600, 1800)),
                "Flow Bytes/s": float(rng.uniform(2500.0, 9000.0)),
                "Flow Packets/s": float(rng.uniform(15.0, 60.0)),
                "Min Packet Length": 40.0,
                "Max Packet Length": 320.0,
                "Packet Length Mean": float(rng.uniform(110.0, 210.0)),
                "Packet Length Std": float(rng.uniform(20.0, 65.0)),
                "Flow IAT Mean": float(rng.uniform(15_000.0, 45_000.0)),
                "Flow IAT Std": float(rng.uniform(2_000.0, 10_000.0)),
                "Flow IAT Max": 80_000.0,
                "Flow IAT Min": 1_000.0,
                "SYN Flag Count": 1,
                "ACK Flag Count": 8,
                "FIN Flag Count": 1,
                "RST Flag Count": 0,
                "Label": "BENIGN",
            }
        )
    for idx in range(rows_per_class):
        src_host = f"10.20.30.{(idx % 8) + 100}"
        dst_host = f"172.16.1.{(idx % 4) + 1}"
        records.append(
            {
                "Source IP": src_host,
                "Destination IP": dst_host,
                "Source Port": int(55000 + idx),
                "Destination Port": 80,
                "Protocol": 6,
                "Flow Duration": int(30_000 + rng.integers(1_000, 15_000)),
                "Total Fwd Packets": int(rng.integers(25, 80)),
                "Total Backward Packets": 0,
                "Total Length of Fwd Packets": int(rng.integers(1500, 4800)),
                "Total Length of Bwd Packets": 0,
                "Flow Bytes/s": float(rng.uniform(40_000.0, 140_000.0)),
                "Flow Packets/s": float(rng.uniform(400.0, 1800.0)),
                "Min Packet Length": 54.0,
                "Max Packet Length": 64.0,
                "Packet Length Mean": 60.0,
                "Packet Length Std": 2.0,
                "Flow IAT Mean": float(rng.uniform(300.0, 1200.0)),
                "Flow IAT Std": float(rng.uniform(50.0, 300.0)),
                "Flow IAT Max": 3_000.0,
                "Flow IAT Min": 100.0,
                "SYN Flag Count": int(rng.integers(25, 80)),
                "ACK Flag Count": 0,
                "FIN Flag Count": 0,
                "RST Flag Count": 0,
                "Label": "DDoS",
            }
        )
    return pd.DataFrame(records)


def test_forbidden_feature_and_schema_compatibility_guards() -> None:
    """Labels, IPs, and mismatched schema versions must raise explicit errors."""
    with pytest.raises(DataLeakageError):
        assert_no_forbidden_features(["protocol", "Label"])
    with pytest.raises(DataLeakageError):
        assert_no_forbidden_features(["src_ip", "duration_sec"])

    validate_schema_compatibility(list(ALL_FLOW_FEATURE_COLUMNS), FLOW_SCHEMA_VERSION)
    with pytest.raises(ModelCompatibilityError):
        validate_schema_compatibility(list(ALL_FLOW_FEATURE_COLUMNS), "aegis.flow.v99")
    with pytest.raises(ModelCompatibilityError):
        validate_schema_compatibility(["unknown_feature_x"], FLOW_SCHEMA_VERSION)


def test_prepare_dataset_frame_and_leakage_safe_splitting() -> None:
    """Preprocessing excludes labels/IPs and splitting prevents cross-split duplicates."""
    df = make_synthetic_cicids_dataframe(30)
    # Inject exact duplicate rows to verify deduplication before splitting
    df_with_dups = pd.concat([df, df.iloc[:5]], ignore_index=True)

    x_df, y_series, groups, schema_report = prepare_dataset_frame(
        df_with_dups, dataset_key="cicids2017"
    )
    assert list(x_df.columns) == list(ALL_FLOW_FEATURE_COLUMNS)
    assert "Label" not in x_df.columns
    assert "src_ip" not in x_df.columns
    assert schema_report["schema_version"] == FLOW_SCHEMA_VERSION
    assert y_series is not None and len(y_series) == 65

    splitter = LeakageSafeSplitter(random_state=42, strategy="auto", deduplicate_before_split=True)
    splits = splitter.split(x_df, y_series, groups=groups)
    assert splits.audit.duplicates_removed_before_split == 5
    assert splits.audit.cross_split_feature_overlap_train_val == 0
    assert splits.audit.cross_split_feature_overlap_train_test == 0
    assert splits.audit.cross_split_feature_overlap_val_test == 0
    assert splits.audit.applied_strategy in {"group_stratified", "stratified"}
    if splits.audit.applied_strategy == "group_stratified":
        assert splits.audit.group_overlap_count == 0


@pytest.mark.parametrize(
    "algorithm",
    ["random_forest", "extra_trees", "hist_gradient_boosting"],
)
def test_supervised_training_evaluation_and_registry_roundtrip(
    tmp_path: Path,
    algorithm: str,
) -> None:
    """Supervised algorithms train, evaluate cleanly, serialize with SHA-256, and score flows."""
    df = make_synthetic_cicids_dataframe(36)
    cfg = TrainingConfig(
        model_name=f"test_{algorithm}",
        algorithm=algorithm,
        n_estimators=25,
        max_iter=25,
        max_depth=8,
        random_seed=42,
    )
    result = train_ml_pipeline(df, dataset_key="cicids2017", config=cfg)

    assert result.schema_version == FLOW_SCHEMA_VERSION
    assert set(result.target_classes) == {"BENIGN", "DDoS"}
    assert result.test_metrics["accuracy"] >= 0.80
    assert result.test_metrics["f1_weighted"] >= 0.80
    assert result.test_metrics["roc_auc"] is not None
    assert "confusion_matrix" in result.test_metrics
    assert len(result.feature_importance) > 0

    registry = ModelRegistry(tmp_path / "models")
    art_path, sha256, meta_path = registry.save_bundle(
        model_name=cfg.model_name,
        model_version="v1",
        model_type=cfg.model_type,
        algorithm=cfg.algorithm,
        schema_version=result.schema_version,
        feature_columns=result.feature_columns,
        target_classes=result.target_classes,
        decision_threshold=result.decision_threshold,
        preprocessor=result.preprocessor,
        estimator=result.estimator,
        label_encoder=result.label_encoder,
        metadata={"test": True},
    )
    assert art_path.exists() and meta_path.exists()

    bundle = ModelRegistry.load_and_validate(art_path, expected_sha256=sha256)
    x_sample, _, _, _ = prepare_dataset_frame(df.head(6), dataset_key="cicids2017")
    preds = predict_with_bundle(bundle, x_sample)
    assert len(preds) == 6
    assert preds[0]["predicted_class"] in {"BENIGN", "DDoS"}
    assert preds[0]["anomaly_score"] is None
    assert preds[0]["confidence_or_probability"] is not None

    with pytest.raises(ModelCompatibilityError):
        ModelRegistry.load_and_validate(art_path, expected_sha256="0" * 64)


def test_isolation_forest_anomaly_detection_distinguishes_scores_from_probabilities(
    tmp_path: Path,
) -> None:
    """IsolationForest returns anomaly_score and NORMAL/ANOMALOUS without attack probabilities."""
    df = make_synthetic_cicids_dataframe(36)
    cfg = TrainingConfig(
        model_name="test_iforest",
        algorithm="isolation_forest",
        n_estimators=30,
        contamination=0.1,
        random_seed=42,
    )
    result = train_ml_pipeline(df, dataset_key="cicids2017", config=cfg)

    assert result.config.model_type == "anomaly_detection"
    assert result.target_classes == ["NORMAL", "ANOMALOUS"]
    assert "score_mean" in result.test_metrics
    assert "score_p95" in result.test_metrics

    registry = ModelRegistry(tmp_path / "models")
    art_path, sha256, _ = registry.save_bundle(
        model_name=cfg.model_name,
        model_version="v1",
        model_type=cfg.model_type,
        algorithm=cfg.algorithm,
        schema_version=result.schema_version,
        feature_columns=result.feature_columns,
        target_classes=result.target_classes,
        decision_threshold=result.decision_threshold,
        preprocessor=result.preprocessor,
        estimator=result.estimator,
        label_encoder=result.label_encoder,
        metadata={},
    )
    bundle = ModelRegistry.load_and_validate(art_path, expected_sha256=sha256)
    x_sample, _, _, _ = prepare_dataset_frame(df.head(4), dataset_key="cicids2017")
    preds = predict_with_bundle(bundle, x_sample)
    assert preds[0]["predicted_class"] in {"NORMAL", "ANOMALOUS"}
    assert preds[0]["anomaly_score"] is not None
    assert preds[0]["confidence_or_probability"] is None


def test_too_small_dataset_raises_ml_error() -> None:
    """Reject tiny datasets rather than pretending a reliable model was trained."""
    df = make_synthetic_cicids_dataframe(5)
    cfg = TrainingConfig(model_name="tiny_reject", algorithm="random_forest", n_estimators=10)
    with pytest.raises(MLError):
        train_ml_pipeline(df, dataset_key="cicids2017", config=cfg)


def test_cicids2017_sentinel_zero_duration_nan_inf_and_invalid_label_regression() -> None:
    """Regression: CICIDS2017 edge cases audit cleanly without Pydantic validation crashes."""
    with pytest.raises(ValidationError):
        StandardFlowFeatures(packets_per_sec=-2_000_000.0)

    base = make_synthetic_cicids_dataframe(1).iloc[0].to_dict()
    rows = [
        # 0: Normal BENIGN flow with identifiers that must be excluded from X
        {
            **base,
            "Flow ID": "192.168.10.10-172.16.0.1-40000-443-6",
            "Timestamp": "07/07/2017 09:00:01",
            "Label": "BENIGN",
        },
        # 1: DDoS flow
        {
            **base,
            "Flow ID": "10.20.30.100-172.16.1.1-55000-80-6",
            "Timestamp": "07/07/2017 09:00:02",
            "Destination Port": 80,
            "SYN Flag Count": 40,
            "Label": "DDoS",
        },
        # 2: Zero-duration flow yielding infinite rates
        {
            **base,
            "Flow Duration": 0,
            "Flow Packets/s": np.inf,
            "Flow Bytes/s": np.inf,
            "Label": "BENIGN",
        },
        # 3: NaN rate & missing feature
        {
            **base,
            "Flow Bytes/s": np.nan,
            "Packet Length Std": None,
            "Label": "BENIGN",
        },
        # 4: Exact CICFlowMeter negative sentinel failure (-1 us -> -2000000 pkt/s, -12000000 B/s)
        {
            **base,
            "Flow Duration": -1,
            "Flow Packets/s": -2_000_000.0,
            "Flow Bytes/s": -12_000_000.0,
            "Flow IAT Min": -13.0,
            "Protocol": 0,
            "Label": "BENIGN",
        },
        # 5: Invalid/missing label row (must be transparently rejected)
        {
            **base,
            "Label": np.nan,
        },
    ]
    df = pd.DataFrame(rows)

    x_df, y_series, _, schema_report = prepare_dataset_frame(
        df, dataset_key="cicids2017", label_column="Label", require_labels=True
    )

    assert list(x_df.columns) == list(ALL_FLOW_FEATURE_COLUMNS)
    assert len(x_df.columns) == 24
    for forbidden in ("Label", "Flow ID", "Timestamp", "Source IP", "Destination IP"):
        assert forbidden not in x_df.columns

    assert y_series is not None
    assert y_series.tolist() == ["BENIGN", "DDoS", "BENIGN", "BENIGN", "BENIGN"]

    # Genuine zero-duration preserved, undefined/sentinel rates set to NaN for train-only imputation
    assert x_df.loc[2, "duration_sec"] == 0.0
    assert pd.isna(x_df.loc[2, "packets_per_sec"])
    assert pd.isna(x_df.loc[2, "bytes_per_sec"])
    assert pd.isna(x_df.loc[3, "bytes_per_sec"])
    assert pd.isna(x_df.loc[3, "pkt_size_std"])
    assert pd.isna(x_df.loc[4, "duration_sec"])
    assert pd.isna(x_df.loc[4, "packets_per_sec"])
    assert pd.isna(x_df.loc[4, "bytes_per_sec"])
    assert pd.isna(x_df.loc[4, "iat_min"])
    assert x_df.loc[4, "protocol"] == "PROTO_0"

    audit = schema_report["preprocessing_audit"]
    assert audit["schema_version"] == FLOW_SCHEMA_VERSION
    assert audit["final_feature_count"] == 24
    assert audit["original_rows"] == 6
    assert audit["rows_retained"] == 5
    assert audit["rows_rejected"] == 1
    assert audit["rows_rejected_invalid_label"] == 1
    assert audit["zero_duration_flows"] == 1
    assert audit["valid_label_count"] == 5
    assert audit["class_distribution"] == {"BENIGN": 4, "DDoS": 1}
    assert audit["missing_values_per_feature"]["bytes_per_sec"] >= 1
    assert audit["missing_values_per_feature"]["pkt_size_std"] >= 1
    assert audit["infinite_values_per_feature"]["packets_per_sec"] == 1
    assert audit["infinite_values_per_feature"]["bytes_per_sec"] == 1
    assert audit["invalid_values_per_feature"]["packets_per_sec"] == 1
    assert audit["invalid_values_per_feature"]["bytes_per_sec"] == 1
    assert audit["invalid_values_per_feature"]["duration_sec"] == 1
    assert audit["invalid_values_per_feature"]["iat_min"] == 1
    assert any("missing/invalid label" in reason for reason in audit["rejection_reasons"])


def test_cicids2017_edge_case_training_uses_train_only_imputation(tmp_path: Path) -> None:
    """Pipeline trains cleanly with negative sentinels and imputes NaNs on train split only."""
    df = make_synthetic_cicids_dataframe(30)
    # Inject CICFlowMeter negative sentinels, zero-duration infs, and NaNs across samples
    df.loc[0, "Flow Duration"] = -1
    df.loc[0, "Flow Packets/s"] = -2_000_000.0
    df.loc[0, "Flow Bytes/s"] = -12_000_000.0
    df.loc[1, "Flow Duration"] = 0
    df.loc[1, "Flow Packets/s"] = np.inf
    df.loc[1, "Flow Bytes/s"] = np.nan

    cfg = TrainingConfig(
        model_name="cicids_edge_rf",
        algorithm="random_forest",
        n_estimators=20,
        max_depth=6,
        random_seed=42,
    )
    result = train_ml_pipeline(df, dataset_key="cicids2017", label_column="Label", config=cfg)

    assert set(result.target_classes) == {"BENIGN", "DDoS"}
    audit = result.schema_report["preprocessing_audit"]
    assert audit["original_rows"] == 60
    assert audit["rows_retained"] == 60
    assert audit["rows_rejected"] == 0
    assert audit["zero_duration_flows"] == 1
    assert audit["invalid_values_per_feature"]["packets_per_sec"] == 1

    registry = ModelRegistry(tmp_path / "models")
    art_path, sha256, _ = registry.save_bundle(
        model_name=cfg.model_name,
        model_version="v1",
        model_type=cfg.model_type,
        algorithm=cfg.algorithm,
        schema_version=result.schema_version,
        feature_columns=result.feature_columns,
        target_classes=result.target_classes,
        decision_threshold=result.decision_threshold,
        preprocessor=result.preprocessor,
        estimator=result.estimator,
        label_encoder=result.label_encoder,
        metadata={"preprocessing_audit": audit},
    )
    bundle = ModelRegistry.load_and_validate(art_path, expected_sha256=sha256)
    x_edge, _, _, _ = prepare_dataset_frame(df.iloc[:4], dataset_key="cicids2017")
    preds = predict_with_bundle(bundle, x_edge)
    assert len(preds) == 4
    assert all(p["predicted_class"] in {"BENIGN", "DDoS"} for p in preds)
