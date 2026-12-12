"""Unit tests for Phase 3 ML preprocessing, leakage prevention, training, and registry."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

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
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION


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
