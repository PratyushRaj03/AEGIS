"""Tests for Phase 3.5 ML generalization investigation, split audits, and feature selection."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from app.core.exceptions import ModelCompatibilityError
from app.ml.cross_dataset import evaluate_model_cross_dataset
from app.ml.feature_pipeline import (
    PORT_AGNOSTIC_FEATURE_COLUMNS,
    prepare_dataset_frame,
    validate_schema_compatibility,
)
from app.ml.generalization import (
    inspect_probability_and_feature_dominance,
    run_generalization_benchmark_suite,
    run_split_strategy_audit,
)
from app.ml.registry import ModelRegistry
from app.ml.splitting import LeakageSafeSplitter
from app.ml.trainer import TrainingConfig, train_ml_pipeline
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION
from tests.test_cross_dataset import _make_capture_frame


def test_port_agnostic_feature_selection_and_robust_scaler_roundtrip(tmp_path: Path) -> None:
    """Port-agnostic 22f models + RobustScaler train cleanly and score via ModelRegistry."""
    validate_schema_compatibility(list(PORT_AGNOSTIC_FEATURE_COLUMNS), FLOW_SCHEMA_VERSION)
    with pytest.raises(ModelCompatibilityError):
        validate_schema_compatibility([], FLOW_SCHEMA_VERSION)

    df_src = _make_capture_frame("Bot", seed_offset=1, rows_per_class=28)
    df_ext = _make_capture_frame("DDoS", seed_offset=2, rows_per_class=20)

    cfg = TrainingConfig(
        model_name="port_agnostic_et",
        algorithm="extra_trees",
        feature_set="port_agnostic_22",
        scaler_type="robust",
        label_mapping_mode="binary_attack",
        strict_label_map=True,
        n_estimators=20,
        max_depth=8,
        min_samples_leaf=2,
        random_seed=42,
    )
    trained = train_ml_pipeline(
        df_src, dataset_key="cicids2017", label_column="Label", config=cfg
    )
    assert trained.feature_columns == list(PORT_AGNOSTIC_FEATURE_COLUMNS)
    assert "src_port" not in trained.feature_columns
    assert "dst_port" not in trained.feature_columns

    registry = ModelRegistry(tmp_path / "models")
    art, sha, _ = registry.save_bundle(
        model_name=cfg.model_name,
        model_version="v1",
        model_type=cfg.model_type,
        algorithm=cfg.algorithm,
        schema_version=trained.schema_version,
        feature_columns=trained.feature_columns,
        target_classes=trained.target_classes,
        decision_threshold=trained.decision_threshold,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=trained.label_encoder,
        metadata={},
    )
    bundle = ModelRegistry.load_and_validate(art, expected_sha256=sha)
    report = evaluate_model_cross_dataset(
        bundle,
        df_ext,
        external_dataset_key="cicids2017",
        external_label_column="Label",
        source_dataset_name="src",
        external_dataset_name="ext",
    )
    assert report["status"] == "completed"
    assert report["leakage_audit"]["feature_count"] == 22


def test_chronological_timestamp_sorting_in_time_ordered_split() -> None:
    """Unsorted timestamps are sorted chronologically before slicing time_ordered splits."""
    df = _make_capture_frame("Bot", seed_offset=1, rows_per_class=18)
    # Assign strictly decreasing timestamps across rows, then verify splitter orders earliest->train
    ts = pd.Series([f"07/07/2017 12:{59 - i:02d}:00" for i in range(len(df))])
    x_df, y_s, groups, _ = prepare_dataset_frame(
        df, dataset_key="cicids2017", label_column="Label", label_mapping_mode="binary_attack"
    )
    # Use synthetic monotonically distinct duration_sec so order is observable
    x_df["duration_sec"] = np.arange(len(x_df), dtype=float)
    splits = LeakageSafeSplitter(strategy="time_ordered", deduplicate_before_split=False).split(
        x_df, y_s, groups=groups, timestamps=ts
    )
    # Earliest timestamps belonged to higher row indices -> appear in X_train
    assert splits.X_train["duration_sec"].min() > splits.X_test["duration_sec"].max()
    assert any("Sorted records chronologically" in note for note in splits.audit.notes)


def test_split_strategy_audit_and_probability_dominance_diagnostics() -> None:
    """Split audit compares stratified/group/time; dominance flags port-heavy importance."""
    df = _make_capture_frame("Bot", seed_offset=1, rows_per_class=26)
    x_df, y_s, groups, _ = prepare_dataset_frame(
        df, dataset_key="cicids2017", label_column="Label", label_mapping_mode="binary_attack"
    )
    ts = pd.Series([f"07/07/2017 09:{i % 60:02d}:00" for i in range(len(x_df))])
    audits = run_split_strategy_audit(x_df, y_s, groups, ts, dataset_name="synthetic_morning")
    requested = [a["requested_strategy"] for a in audits]
    assert requested == ["stratified", "group_stratified", "time_ordered"]
    group_entry = next(a for a in audits if a["requested_strategy"] == "group_stratified")
    assert group_entry["group_overlap_count"] == 0

    diag = inspect_probability_and_feature_dominance(
        y_ext_binary=np.array([0, 0, 1, 1]),
        ext_scores=np.array([0.05, 0.10, 0.20, 0.30]),
        saved_threshold=0.45,
        feature_importances=[
            {"feature": "dst_port", "importance": 0.30},
            {"feature": "src_port", "importance": 0.10},
            {"feature": "pkt_size_mean", "importance": 0.20},
        ],
        shift_summary={
            "top_shifted_features": [
                {"feature": "pkt_size_mean", "ks_statistic": 0.41, "standardized_mean_shift": 1.2}
            ]
        },
        is_probability=True,
    )
    assert diag["saved_threshold"] == 0.45
    assert diag["diagnostic_only_never_tuned"] is True
    assert diag["dataset_specific_port_dominance"] is True
    assert diag["port_importance_share"] == pytest.approx(0.4)


def test_generalization_benchmark_suite_runs_all_candidates_and_directions() -> None:
    """Benchmark suite evaluates all 6 candidates across A->B and B->A without leakage."""
    df_a = _make_capture_frame("Bot", seed_offset=1, rows_per_class=24)
    df_b = _make_capture_frame("DDoS", seed_offset=2, rows_per_class=24)

    report = run_generalization_benchmark_suite(
        df_a,
        df_b,
        dataset_a_key="cicids2017",
        dataset_b_key="cicids2017",
        dataset_a_name="Morning",
        dataset_b_name="Afternoon",
        fast_mode=True,
    )
    assert report["status"] == "completed"
    assert len(report["candidates"]) == 12
    assert len(report["split_strategy_audits"]) == 6
    assert report["leakage_guarantees"]["external_refit"] is False
    assert report["leakage_guarantees"]["external_threshold_tuning"] is False
    assert report["leakage_guarantees"]["failed_experiments_preserved"] is True
