"""Tests for leakage-free binary cross-dataset generalization and shift auditing."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pandas as pd
import pytest

from app.core.application import ApplicationContext
from app.core.exceptions import MLError, ModelCompatibilityError
from app.ml.cross_dataset import compute_binary_error_rates, evaluate_model_cross_dataset
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    get_attack_family,
    map_binary_attack_label,
    normalize_target_label,
    prepare_dataset_frame,
)
from app.ml.registry import LoadedModelBundle
from app.ml.trainer import TrainingConfig, train_ml_pipeline
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def _make_capture_frame(
    attack_label: str, *, seed_offset: int, rows_per_class: int = 24
) -> pd.DataFrame:
    """Create a synthetic CICIDS-shaped capture containing BENIGN and one attack label."""
    df = make_synthetic_cicids_dataframe(rows_per_class).copy()
    df.loc[df["Label"] == "DDoS", "Label"] = attack_label
    # Distinct source endpoints and slightly shifted numeric features to emulate cross-capture shift
    df["Source IP"] = [f"10.{seed_offset}.1.{(i % 6) + 1}" for i in range(len(df))]
    df["Destination IP"] = [f"172.{seed_offset}.2.{(i % 3) + 1}" for i in range(len(df))]
    df["Flow ID"] = [f"flow-{seed_offset}-{i}" for i in range(len(df))]
    df["Timestamp"] = [f"07/07/2017 10:00:{i % 60:02d}" for i in range(len(df))]
    if seed_offset > 1:
        df["Flow Duration"] = df["Flow Duration"] + 15_000
    return df


def test_binary_label_mapping_preserves_defaults_and_rejects_unsupported() -> None:
    """Binary ATTACK mapping maps BENIGN/Bot/DDoS cleanly without changing default preserve mode."""
    assert map_binary_attack_label("BENIGN") == "BENIGN"
    assert map_binary_attack_label("Bot") == "ATTACK"
    assert map_binary_attack_label("DDoS") == "ATTACK"
    assert map_binary_attack_label(np.nan) is None

    df = _make_capture_frame("Bot", seed_offset=1, rows_per_class=6)
    # Default preserve mode leaves Bot intact
    _, y_pres, _, audit_pres = prepare_dataset_frame(
        df, dataset_key="cicids2017", label_column="Label"
    )
    assert y_pres is not None and set(y_pres) == {"BENIGN", "Bot"}
    assert audit_pres["preprocessing_audit"]["label_mapping_mode"] == "preserve"

    # Explicit binary_attack mode maps Bot -> ATTACK while keeping original_class_distribution
    _, y_bin, _, audit_bin = prepare_dataset_frame(
        df,
        dataset_key="cicids2017",
        label_column="Label",
        label_mapping_mode="binary_attack",
        strict_label_map=True,
    )
    assert y_bin is not None and set(y_bin) == {"BENIGN", "ATTACK"}
    assert audit_bin["preprocessing_audit"]["original_class_distribution"] == {
        "BENIGN": 6,
        "Bot": 6,
    }
    assert audit_bin["preprocessing_audit"]["class_distribution"] == {"BENIGN": 6, "ATTACK": 6}

    # Supported CICIDS2017 & UNSW-NB15 attack families including DoS slowloris & Web Attacks
    newly_supported = [
        ("DoS slowloris", "DoS slowloris", "DoS"),
        ("DOS SLOWLORIS", "DoS slowloris", "DoS"),
        ("DoS Slowhttptest", "DoS Slowhttptest", "DoS"),
        ("DoS Hulk", "DoS Hulk", "DoS"),
        ("DoS GoldenEye", "DoS GoldenEye", "DoS"),
        ("Heartbleed", "Heartbleed", "Exploitation"),
        ("PortScan", "PortScan", "Reconnaissance"),
        ("FTP-Patator", "FTP-Patator", "Brute Force"),
        ("SSH-Patator", "SSH-Patator", "Brute Force"),
        ("Infiltration", "Infiltration", "Infiltration"),
        ("Web Attack \x96 Brute Force", "Web Attack - Brute Force", "Web Attack"),
        ("Web Attack \ufffd XSS", "Web Attack - XSS", "Web Attack"),
        ("Web Attack – Sql Injection", "Web Attack - Sql Injection", "Web Attack"),
        ("Exploits", "Exploits", "Exploitation"),
    ]
    for raw_lbl, expected_canon, expected_family in newly_supported:
        assert normalize_target_label(raw_lbl) == expected_canon
        assert get_attack_family(raw_lbl) == expected_family
        assert map_binary_attack_label(raw_lbl, strict=True) == "ATTACK"

    # Preserve distinct attack family labels during multiclass prepare_dataset_frame
    df_multi = _make_capture_frame("DoS slowloris", seed_offset=1, rows_per_class=6)
    df_multi.loc[df_multi.index[-2:], "Label"] = "DoS Hulk"
    _, y_multi, _, _ = prepare_dataset_frame(
        df_multi, dataset_key="cicids2017", label_column="Label", label_mapping_mode="preserve"
    )
    assert y_multi is not None and {"BENIGN", "DoS slowloris", "DoS Hulk"}.issubset(set(y_multi))

    # Unknown/unsupported class must fail loudly under strict mapping (never map to BENIGN)
    df_bad = df.copy()
    df_bad.loc[0, "Label"] = "UNKNOWN_SYNTHETIC_THREAT"
    with pytest.raises(ModelCompatibilityError, match="Unsupported class label"):
        prepare_dataset_frame(
            df_bad,
            dataset_key="cicids2017",
            label_column="Label",
            label_mapping_mode="binary_attack",
            strict_label_map=True,
        )


def test_both_evaluation_directions_train_only_preprocessing_and_threshold_preservation(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Run both A->B and B->A directions proving zero refit, preserved threshold, and FPR/FNR."""
    df_a = _make_capture_frame("Bot", seed_offset=1, rows_per_class=28)
    df_b = _make_capture_frame("DDoS", seed_offset=2, rows_per_class=28)

    path_a = tmp_path / "capture_morning.csv"
    path_b = tmp_path / "capture_afternoon.csv"
    df_a.to_csv(path_a, index=False)
    df_b.to_csv(path_b, index=False)

    imp_a = isolated_context.dataset_service.import_csv_dataset(
        path_a, dataset_key_hint="cicids2017"
    )
    imp_b = isolated_context.dataset_service.import_csv_dataset(
        path_b, dataset_key_hint="cicids2017"
    )

    ml = isolated_context.ml_service
    cfg_a = TrainingConfig(
        model_name="exp_a_morning_bin",
        algorithm="random_forest",
        n_estimators=20,
        max_depth=6,
        random_seed=42,
    )
    res_a = ml.run_binary_cross_dataset_experiment(
        source_import_id=imp_a["import_id"],
        external_import_id=imp_b["import_id"],
        experiment_name="Experiment A: Morning -> Afternoon",
        config=cfg_a,
    )
    assert res_a["status"] == "completed"
    assert res_a["leakage_audit"]["external_refit"] is False
    assert res_a["leakage_audit"]["threshold_tuned_on_external"] is False
    assert res_a["leakage_audit"]["forbidden_columns_excluded"] is True
    assert "benign_false_positive_rate" in res_a["cross_metrics"]
    assert "attack_false_negative_rate" in res_a["cross_metrics"]
    assert res_a["distribution_shift"]["features_compared_count"] > 0
    assert len(res_a["limitations"]) >= 3

    cfg_b = TrainingConfig(
        model_name="exp_b_afternoon_bin",
        algorithm="random_forest",
        n_estimators=20,
        max_depth=6,
        random_seed=42,
    )
    res_b = ml.run_binary_cross_dataset_experiment(
        source_import_id=imp_b["import_id"],
        external_import_id=imp_a["import_id"],
        experiment_name="Experiment B: Afternoon -> Morning",
        config=cfg_b,
    )
    assert res_b["status"] == "completed"
    assert res_b["cross_metrics"]["sample_count"] == len(df_a)
    assert res_a["cross_metrics"]["sample_count"] == len(df_b)

    # Same-dataset cross evaluation must be rejected to prevent self-evaluation leakage
    with pytest.raises(MLError, match="distinct"):
        ml.run_binary_cross_dataset_experiment(
            source_import_id=imp_a["import_id"],
            external_import_id=imp_a["import_id"],
        )


def test_cross_eval_preserves_custom_threshold_and_never_refits_preprocessor() -> None:
    """Verify preprocessor.fit is never called and decision_threshold is preserved."""
    df_src = _make_capture_frame("Bot", seed_offset=1, rows_per_class=25)
    df_ext = _make_capture_frame("DDoS", seed_offset=3, rows_per_class=20)
    # Remove one feature column on external capture to verify missing feature auditing without crash
    df_ext["RST Flag Count"] = np.nan

    cfg = TrainingConfig(
        model_name="frozen_check",
        algorithm="random_forest",
        n_estimators=15,
        max_depth=6,
        label_mapping_mode="binary_attack",
        strict_label_map=True,
    )
    trained = train_ml_pipeline(
        df_src, dataset_key="cicids2017", label_column="Label", config=cfg
    )
    custom_threshold = 0.2345

    # Spy on preprocessor.fit and fit_transform to ensure neither is ever invoked on external data
    trained.preprocessor.fit = MagicMock(side_effect=AssertionError("fit() forbidden on external"))
    trained.preprocessor.fit_transform = MagicMock(
        side_effect=AssertionError("fit_transform() forbidden on external")
    )

    bundle = LoadedModelBundle(
        model_name="frozen_check",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=list(ALL_FLOW_FEATURE_COLUMNS),
        target_classes=trained.target_classes,
        decision_threshold=custom_threshold,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=trained.label_encoder,
    )

    report = evaluate_model_cross_dataset(
        bundle,
        df_ext,
        external_dataset_key="cicids2017",
        external_label_column="Label",
        source_dataset_name="src",
        external_dataset_name="ext",
    )
    assert report["decision_threshold"] == custom_threshold
    assert report["cross_metrics"]["decision_threshold"] == custom_threshold
    assert report["leakage_audit"]["saved_decision_threshold_preserved"] == custom_threshold
    assert "rst_flag_count" in report["leakage_audit"]["unavailable_external_features"]


def test_cross_eval_rejects_schema_mismatch_unsupported_models_and_empty_numeric_features() -> None:
    """Schema mismatch, non-binary/anomaly models, and unmapped CSV schemas fail safely."""
    df_src = _make_capture_frame("Bot", seed_offset=1, rows_per_class=25)
    df_ext = _make_capture_frame("DDoS", seed_offset=2, rows_per_class=15)

    trained = train_ml_pipeline(
        df_src,
        dataset_key="cicids2017",
        label_column="Label",
        config=TrainingConfig(
            model_name="rf",
            algorithm="random_forest",
            n_estimators=12,
            label_mapping_mode="binary_attack",
        ),
    )

    # 1. Schema version mismatch
    bad_schema_bundle = LoadedModelBundle(
        model_name="rf",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version="aegis.flow.v99",
        feature_columns=list(ALL_FLOW_FEATURE_COLUMNS),
        target_classes=trained.target_classes,
        decision_threshold=0.5,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=trained.label_encoder,
    )
    with pytest.raises(ModelCompatibilityError, match="Incompatible"):
        evaluate_model_cross_dataset(
            bad_schema_bundle,
            df_ext,
            external_dataset_key="cicids2017",
            external_label_column="Label",
        )

    # 2. Unsupported anomaly detection model
    anomaly_bundle = LoadedModelBundle(
        model_name="iforest",
        model_version="v1",
        model_type="anomaly_detection",
        algorithm="isolation_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=list(ALL_FLOW_FEATURE_COLUMNS),
        target_classes=["NORMAL", "ANOMALOUS"],
        decision_threshold=0.0,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=None,
    )
    with pytest.raises(ModelCompatibilityError, match="supervised"):
        evaluate_model_cross_dataset(
            anomaly_bundle,
            df_ext,
            external_dataset_key="cicids2017",
            external_label_column="Label",
        )

    # 3. Single-class & unrecognized-class models must be rejected clearly
    single_cls_bundle = LoadedModelBundle(
        model_name="rf_single",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=list(ALL_FLOW_FEATURE_COLUMNS),
        target_classes=["BENIGN"],
        decision_threshold=None,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=trained.label_encoder,
    )
    with pytest.raises(ModelCompatibilityError, match="at least 2 target classes"):
        evaluate_model_cross_dataset(
            single_cls_bundle,
            df_ext,
            external_dataset_key="cicids2017",
            external_label_column="Label",
        )

    # 3b. Real multiclass supervised model (BENIGN + DoS slowloris + DoS Hulk) projects cleanly
    df_multi_train = _make_capture_frame("DoS slowloris", seed_offset=3, rows_per_class=24)
    dos_idx = df_multi_train[df_multi_train["Label"] == "DoS slowloris"].index[:12]
    df_multi_train.loc[dos_idx, "Label"] = "DoS Hulk"
    trained_multi = train_ml_pipeline(
        df_multi_train,
        dataset_key="cicids2017",
        config=TrainingConfig(
            model_name="rf_multi_dos",
            algorithm="random_forest",
            n_estimators=15,
            max_depth=5,
            random_seed=42,
        ),
        label_column="Label",
    )
    multi_bundle = LoadedModelBundle(
        model_name="rf_multi_dos",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=list(trained_multi.feature_columns),
        target_classes=list(trained_multi.target_classes),
        decision_threshold=trained_multi.decision_threshold,
        preprocessor=trained_multi.preprocessor,
        estimator=trained_multi.estimator,
        label_encoder=trained_multi.label_encoder,
    )
    multi_res = evaluate_model_cross_dataset(
        multi_bundle,
        _make_capture_frame("PortScan", seed_offset=4, rows_per_class=16),
        external_dataset_key="cicids2017",
        external_label_column="Label",
    )
    assert multi_res["status"] == "completed"
    assert set(multi_res["label_mapping"]["model_projection"].values()) == {"BENIGN", "ATTACK"}

    # 4. Completely unmappable external CSV (zero numeric features populated)
    valid_bundle = LoadedModelBundle(
        model_name="rf",
        model_version="v1",
        model_type="supervised",
        algorithm="random_forest",
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=list(ALL_FLOW_FEATURE_COLUMNS),
        target_classes=trained.target_classes,
        decision_threshold=0.5,
        preprocessor=trained.preprocessor,
        estimator=trained.estimator,
        label_encoder=trained.label_encoder,
    )
    df_no_features = pd.DataFrame({"unrelated_col": ["x", "y"], "Label": ["BENIGN", "DDoS"]})
    with pytest.raises(ModelCompatibilityError, match="zero mappable numeric"):
        evaluate_model_cross_dataset(
            valid_bundle,
            df_no_features,
            external_dataset_key="custom_csv",
            external_label_column="Label",
        )


def test_compute_binary_error_rates_exact_counts() -> None:
    """Verify BENIGN FPR and ATTACK FNR formulas directly from confusion counts."""
    y_true = np.array([0, 0, 0, 0, 1, 1, 1, 1])  # 4 BENIGN, 4 ATTACK
    y_pred = np.array([0, 0, 0, 1, 1, 1, 1, 0])  # TN=3, FP=1, TP=3, FN=1
    rates = compute_binary_error_rates(y_true, y_pred)
    assert rates["tn"] == 3
    assert rates["fp"] == 1
    assert rates["fn"] == 1
    assert rates["tp"] == 3
    assert rates["benign_false_positive_rate"] == 0.25
    assert rates["attack_false_negative_rate"] == 0.25
