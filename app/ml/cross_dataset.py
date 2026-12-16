"""Leakage-free cross-dataset generalization evaluation and distribution-shift audit."""

from __future__ import annotations

import time
from collections.abc import Callable
from threading import Event
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp

from app.core.exceptions import MLError, ModelCompatibilityError, WorkerCancelledError
from app.ml.evaluator import evaluate_supervised_split
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    BINARY_ATTACK_LABEL_MAP,
    DEFAULT_BINARY_MAPPING_SPEC,
    NUMERIC_FLOW_FEATURES,
    assert_no_forbidden_features,
    map_binary_attack_label,
    prepare_dataset_frame,
    validate_schema_compatibility,
)
from app.ml.registry import LoadedModelBundle
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION


def _check_cancel(cancel_event: Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError("Cross-dataset evaluation cancelled by user.")


def compute_binary_error_rates(
    y_true_binary: np.ndarray,
    y_pred_binary: np.ndarray,
) -> dict[str, float | int]:
    """Compute BENIGN false positive rate and ATTACK false negative rate (0=BENIGN, 1=ATTACK)."""
    tn = int(np.sum((y_true_binary == 0) & (y_pred_binary == 0)))
    fp = int(np.sum((y_true_binary == 0) & (y_pred_binary == 1)))
    fn = int(np.sum((y_true_binary == 1) & (y_pred_binary == 0)))
    tp = int(np.sum((y_true_binary == 1) & (y_pred_binary == 1)))

    benign_total = tn + fp
    attack_total = tp + fn
    fpr = round(fp / benign_total, 4) if benign_total > 0 else 0.0
    fnr = round(fn / attack_total, 4) if attack_total > 0 else 0.0
    specificity = round(tn / benign_total, 4) if benign_total > 0 else 0.0
    tpr = round(tp / attack_total, 4) if attack_total > 0 else 0.0

    return {
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        "benign_false_positive_rate": fpr,
        "attack_false_negative_rate": fnr,
        "benign_specificity": specificity,
        "attack_recall_tpr": tpr,
    }


def _class_proportions(y_series: pd.Series | None) -> dict[str, float]:
    if y_series is None or len(y_series) == 0:
        return {}
    total = float(len(y_series))
    counts = y_series.astype(str).value_counts()
    return {str(k): round(float(v) / total, 4) for k, v in counts.items()}


def _protocol_proportions(x_df: pd.DataFrame) -> dict[str, float]:
    if x_df.empty or "protocol" not in x_df.columns:
        return {}
    total = float(len(x_df))
    counts = x_df["protocol"].astype(str).value_counts()
    return {str(k): round(float(v) / total, 4) for k, v in counts.items()}


def compute_distribution_shift_summary(
    x_external: pd.DataFrame,
    y_external: pd.Series | None,
    *,
    x_source: pd.DataFrame | None = None,
    y_source: pd.Series | None = None,
    groups_source: pd.Series | None = None,
    groups_external: pd.Series | None = None,
    source_name: str = "Source Dataset",
    external_name: str = "External Dataset",
    top_n_features: int = 8,
) -> dict[str, Any]:
    """Quantify class-ratio, protocol, and numeric feature distribution shifts cleanly."""
    ext_class_props = _class_proportions(y_external)
    src_class_props = _class_proportions(y_source)
    ext_proto_props = _protocol_proportions(x_external)
    src_proto_props = _protocol_proportions(x_source) if x_source is not None else {}

    ext_hashes = pd.util.hash_pandas_object(x_external[list(ALL_FLOW_FEATURE_COLUMNS)], index=False)
    external_exact_duplicates = int(ext_hashes.duplicated().sum())

    cross_overlap_rows: int | None = None
    group_overlap_count: int | None = None
    feature_shifts: list[dict[str, Any]] = []

    if x_source is not None and not x_source.empty:
        src_hashes = pd.util.hash_pandas_object(
            x_source[list(ALL_FLOW_FEATURE_COLUMNS)], index=False
        )
        src_hash_set = set(src_hashes.tolist())
        cross_overlap_rows = int(sum(1 for h in ext_hashes.tolist() if h in src_hash_set))

        if groups_source is not None and groups_external is not None:
            src_grps = set(groups_source.dropna().astype(str))
            ext_grps = set(groups_external.dropna().astype(str))
            group_overlap_count = int(len(src_grps & ext_grps))

        for col in NUMERIC_FLOW_FEATURES:
            s_vals = x_source[col].dropna().to_numpy(dtype=np.float64)
            e_vals = x_external[col].dropna().to_numpy(dtype=np.float64)
            if len(s_vals) == 0 or len(e_vals) == 0:
                continue

            src_mean = float(np.mean(s_vals))
            src_std = float(np.std(s_vals))
            ext_mean = float(np.mean(e_vals))
            ext_std = float(np.std(e_vals))
            src_med = float(np.median(s_vals))
            ext_med = float(np.median(e_vals))

            # Avoid division by zero when a source feature is constant
            z_shift = abs(ext_mean - src_mean) / max(src_std, 1e-6)
            ks_res = ks_2samp(s_vals, e_vals)
            ks_stat = float(ks_res.statistic)

            src_miss = float(x_source[col].isna().mean())
            ext_miss = float(x_external[col].isna().mean())

            feature_shifts.append(
                {
                    "feature": col,
                    "ks_statistic": round(ks_stat, 4),
                    "standardized_mean_shift": round(float(z_shift), 4),
                    "source_mean": round(src_mean, 4),
                    "external_mean": round(ext_mean, 4),
                    "source_median": round(src_med, 4),
                    "external_median": round(ext_med, 4),
                    "source_std": round(src_std, 4),
                    "external_std": round(ext_std, 4),
                    "missing_rate_delta": round(ext_miss - src_miss, 4),
                }
            )

        feature_shifts.sort(
            key=lambda item: (item["ks_statistic"], item["standardized_mean_shift"]),
            reverse=True,
        )

    src_attack_rate = (
        round(float(src_class_props.get("ATTACK", 0.0)), 4) if src_class_props else None
    )
    ext_attack_rate = (
        round(float(ext_class_props.get("ATTACK", 0.0)), 4) if ext_class_props else None
    )
    attack_shift = (
        round(ext_attack_rate - src_attack_rate, 4)
        if src_attack_rate is not None and ext_attack_rate is not None
        else None
    )

    return {
        "source_dataset": source_name,
        "external_dataset": external_name,
        "source_rows": int(len(x_source)) if x_source is not None else None,
        "external_rows": int(len(x_external)),
        "external_exact_duplicates": external_exact_duplicates,
        "cross_dataset_feature_overlap_rows": cross_overlap_rows,
        "cross_dataset_endpoint_group_overlap": group_overlap_count,
        "source_class_proportions": src_class_props,
        "external_class_proportions": ext_class_props,
        "attack_rate_shift": attack_shift,
        "source_protocol_distribution": src_proto_props,
        "external_protocol_distribution": ext_proto_props,
        "top_shifted_features": feature_shifts[:top_n_features],
        "features_compared_count": len(feature_shifts),
    }


def _validate_binary_model_for_cross_eval(
    bundle: LoadedModelBundle,
    *,
    label_map: dict[str, str],
) -> tuple[list[int], dict[str, str]]:
    """Validate schema, supervised mode, and binary BENIGN-vs-ATTACK projectability."""
    validate_schema_compatibility(bundle.feature_columns, bundle.schema_version)
    if bundle.schema_version != FLOW_SCHEMA_VERSION:
        raise ModelCompatibilityError(
            f"Incompatible model schema '{bundle.schema_version}' "
            f"(expected '{FLOW_SCHEMA_VERSION}')."
        )
    if bundle.model_type != "supervised":
        raise ModelCompatibilityError(
            f"Cross-dataset binary evaluation requires a supervised classifier, "
            f"not '{bundle.model_type}'."
        )
    if len(bundle.target_classes) < 2:
        raise ModelCompatibilityError(
            f"Cross-dataset binary evaluation requires at least 2 target classes; "
            f"model '{bundle.model_name}' defines {bundle.target_classes}."
        )

    mapped_classes: dict[str, str] = {}
    for cls_name in bundle.target_classes:
        mapped = map_binary_attack_label(cls_name, label_map=label_map, strict=True)
        assert mapped is not None
        mapped_classes[cls_name] = mapped

    if set(mapped_classes.values()) != {"BENIGN", "ATTACK"}:
        raise ModelCompatibilityError(
            f"Model classes {bundle.target_classes} do not resolve cleanly to "
            f"{{'BENIGN', 'ATTACK'}} under mapping {mapped_classes}."
        )

    attack_indices = [
        idx
        for idx, cls_name in enumerate(bundle.target_classes)
        if mapped_classes[cls_name] == "ATTACK"
    ]
    return attack_indices, mapped_classes


def _compute_performance_delta(
    in_domain: dict[str, Any] | None,
    cross: dict[str, Any],
) -> dict[str, float | None]:
    if not in_domain:
        return {}
    keys = (
        "accuracy",
        "precision_weighted",
        "recall_weighted",
        "f1_weighted",
        "f1_macro",
        "roc_auc",
        "pr_auc",
    )
    deltas: dict[str, float | None] = {}
    for k in keys:
        v_in = in_domain.get(k)
        v_cr = cross.get(k)
        if isinstance(v_in, (int, float)) and isinstance(v_cr, (int, float)):
            deltas[f"{k}_delta"] = round(float(v_cr) - float(v_in), 4)
        else:
            deltas[f"{k}_delta"] = None
    return deltas


def evaluate_model_cross_dataset(
    bundle: LoadedModelBundle,
    df_external: pd.DataFrame,
    *,
    external_dataset_key: str,
    external_label_column: str | None = None,
    source_dataset_name: str = "",
    external_dataset_name: str = "",
    in_domain_test_metrics: dict[str, Any] | None = None,
    train_duration_sec: float | None = None,
    x_source_ref: pd.DataFrame | None = None,
    y_source_ref: pd.Series | None = None,
    groups_source_ref: pd.Series | None = None,
    label_map: dict[str, str] | None = None,
    progress_callback: Callable[[int, str], None] | None = None,
    cancel_event: Event | None = None,
) -> dict[str, Any]:
    """Evaluate a pre-trained model strictly without refitting or threshold tuning."""
    _check_cancel(cancel_event)
    effective_map = dict(label_map or BINARY_ATTACK_LABEL_MAP)

    if progress_callback:
        progress_callback(
            15, f"Validating compatibility ({bundle.model_name} {bundle.model_version})..."
        )

    attack_indices, model_class_mapping = _validate_binary_model_for_cross_eval(
        bundle, label_map=effective_map
    )

    if len(bundle.feature_columns) < 2 or not any(
        col in NUMERIC_FLOW_FEATURES for col in bundle.feature_columns
    ):
        raise ModelCompatibilityError(
            "Model feature columns must contain canonical numeric aegis.flow.v1 attributes."
        )

    if progress_callback:
        progress_callback(35, f"Mapping external evaluation dataset '{external_dataset_name}'...")

    x_ext, y_ext, groups_ext, schema_report = prepare_dataset_frame(
        df_external,
        dataset_key=external_dataset_key,
        label_column=external_label_column,
        require_labels=True,
        label_mapping_mode="binary_attack",
        binary_label_map=effective_map,
        strict_label_map=True,
        cancel_event=cancel_event,
    )
    _check_cancel(cancel_event)

    assert_no_forbidden_features(list(x_ext.columns))
    if y_ext is None or len(y_ext) == 0:
        raise MLError("External evaluation dataset has no valid ground-truth labels.")

    populated_numeric = [
        c for c in schema_report.get("populated_features", []) if c in NUMERIC_FLOW_FEATURES
    ]
    if not populated_numeric:
        raise ModelCompatibilityError(
            "External evaluation dataset contains zero mappable numeric aegis.flow.v1 features; "
            f"unavailable features: {schema_report.get('unavailable_features')}."
        )

    if progress_callback:
        progress_callback(
            60,
            "Transforming external flows with frozen training preprocessor (no refit)...",
        )

    t0 = time.perf_counter()
    aligned_x = x_ext[bundle.feature_columns]
    # Strict zero-leakage invariant: transform ONLY using previously fit bundle.preprocessor.
    x_ext_t = bundle.preprocessor.transform(aligned_x)

    applied_threshold = (
        float(bundle.decision_threshold) if bundle.decision_threshold is not None else 0.5
    )

    y_true_bin = np.array([0 if str(lbl) == "BENIGN" else 1 for lbl in y_ext], dtype=int)
    if hasattr(bundle.estimator, "predict_proba"):
        raw_proba = bundle.estimator.predict_proba(x_ext_t)
        pos_proba = np.clip(np.sum(raw_proba[:, attack_indices], axis=1), 0.0, 1.0)
        y_proba_bin = np.column_stack([1.0 - pos_proba, pos_proba])
        y_pred_bin = (pos_proba >= applied_threshold).astype(int)
    else:
        raw_pred = bundle.estimator.predict(x_ext_t)
        attack_set = set(attack_indices)
        y_pred_bin = np.array([1 if int(p) in attack_set else 0 for p in raw_pred], dtype=int)
        y_proba_bin = None

    _check_cancel(cancel_event)
    if progress_callback:
        progress_callback(78, "Computing cross-dataset classification & error-rate metrics...")

    cross_metrics = evaluate_supervised_split(
        y_true_bin,
        y_pred_bin,
        y_proba_bin,
        class_names=["BENIGN", "ATTACK"],
        decision_threshold=applied_threshold,
    )
    error_rates = compute_binary_error_rates(y_true_bin, y_pred_bin)
    cross_metrics.update(error_rates)
    eval_duration_sec = round(time.perf_counter() - t0, 4)

    if progress_callback:
        progress_callback(90, "Auditing distribution shift & data leakage guards...")

    shift_summary = compute_distribution_shift_summary(
        x_ext,
        y_ext,
        x_source=x_source_ref,
        y_source=y_source_ref,
        groups_source=groups_source_ref,
        groups_external=groups_ext,
        source_name=source_dataset_name or f"{bundle.model_name} {bundle.model_version}",
        external_name=external_dataset_name or external_dataset_key,
    )

    prep_audit = schema_report.get("preprocessing_audit", {})
    unavailable_features = list(schema_report.get("unavailable_features", []))

    in_domain_copy = dict(in_domain_test_metrics) if in_domain_test_metrics else {}
    if in_domain_copy and "confusion_matrix" in in_domain_copy:
        cm_in = in_domain_copy["confusion_matrix"].get("matrix", [])
        cm_labels = in_domain_copy["confusion_matrix"].get("labels", [])
        if len(cm_labels) == 2 and len(cm_in) == 2 and "BENIGN" in cm_labels:
            b_idx = cm_labels.index("BENIGN")
            a_idx = 1 - b_idx
            tn_in = int(cm_in[b_idx][b_idx])
            fp_in = int(cm_in[b_idx][a_idx])
            fn_in = int(cm_in[a_idx][b_idx])
            tp_in = int(cm_in[a_idx][a_idx])
            in_domain_copy["benign_false_positive_rate"] = (
                round(fp_in / (tn_in + fp_in), 4) if (tn_in + fp_in) > 0 else 0.0
            )
            in_domain_copy["attack_false_negative_rate"] = (
                round(fn_in / (tp_in + fn_in), 4) if (tp_in + fn_in) > 0 else 0.0
            )

    perf_delta = _compute_performance_delta(in_domain_copy or None, cross_metrics)

    leakage_audit = {
        "fit_scope": "train_split_only",
        "external_refit": False,
        "threshold_tuned_on_external": False,
        "saved_decision_threshold_preserved": applied_threshold,
        "model_class_projection": model_class_mapping,
        "forbidden_columns_excluded": True,
        "schema_version": bundle.schema_version,
        "feature_count": len(bundle.feature_columns),
        "feature_order_verified": list(aligned_x.columns) == list(bundle.feature_columns),
        "unavailable_external_features": unavailable_features,
        "external_exact_duplicates": shift_summary["external_exact_duplicates"],
        "cross_dataset_feature_overlap_rows": shift_summary[
            "cross_dataset_feature_overlap_rows"
        ],
        "cross_dataset_endpoint_group_overlap": shift_summary[
            "cross_dataset_endpoint_group_overlap"
        ],
    }

    orig_dist = schema_report.get("preprocessing_audit", {}).get(
        "original_class_distribution", {}
    )
    orig_classes = sorted(orig_dist.keys())
    src_classes = sorted(c for c in model_class_mapping if c != "BENIGN")
    ext_classes = sorted(c for c in orig_classes if c != "BENIGN")
    limitations = [
        (
            f"Binary ATTACK transfer test only: mapping source attack classes ({src_classes}) and "
            f"unseen capture classes ({ext_classes or ['ATTACK']}) to 'ATTACK' tests whether "
            "BENIGN-vs-ATTACK decision boundaries transfer, not specific attack-family recognition."
        ),
        (
            "Capture-specific baseline & class ratio shift: separate benchmark captures differ "
            "sharply in attack prevalence, flow rates, protocol mix, and packet-size signatures, "
            "which can degrade cross-capture recall or false positive rates."
        ),
        (
            "Preserved validation threshold: keeping the source validation threshold "
            f"({applied_threshold}) prevents test leakage cleanly, even if class-prior shifts make "
            "that operating point suboptimal on the unseen capture."
        ),
        (
            "Not a claim of universal real-world detection performance: evaluation covers offline "
            "benchmark captures under controlled conditions."
        ),
    ]
    if unavailable_features:
        limitations.append(
            f"Unsupported/missing external features ({unavailable_features}) remained NaN and "
            "were imputed solely via the frozen training-split median imputer."
        )

    return {
        "status": "completed",
        "source_dataset_name": source_dataset_name,
        "external_dataset_name": external_dataset_name,
        "model_name": bundle.model_name,
        "model_version": bundle.model_version,
        "algorithm": bundle.algorithm,
        "schema_version": bundle.schema_version,
        "label_mapping": {
            "spec": DEFAULT_BINARY_MAPPING_SPEC,
            "model_projection": model_class_mapping,
            "preserved_source_multiclass_labels": True,
        },
        "decision_threshold": applied_threshold,
        "train_duration_sec": train_duration_sec,
        "eval_duration_sec": eval_duration_sec,
        "in_domain_metrics": in_domain_copy,
        "cross_metrics": cross_metrics,
        "performance_delta": perf_delta,
        "confusion_matrix": cross_metrics["confusion_matrix"],
        "distribution_shift": shift_summary,
        "leakage_audit": leakage_audit,
        "preprocessing_audit": prep_audit,
        "limitations": limitations,
    }
