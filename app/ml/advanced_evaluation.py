"""Phase 9.1 advanced ML evaluation, calibration, FP/FN analysis, and statistical drift engine."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from threading import Event
from typing import Any

import numpy as np
import pandas as pd
from scipy.stats import ks_2samp
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss
from sklearn.model_selection import train_test_split

from app.core.exceptions import MLError, WorkerCancelledError
from app.ml.evaluator import evaluate_supervised_split
from app.ml.feature_pipeline import (
    NUMERIC_FLOW_FEATURES,
    assert_no_forbidden_features,
    map_binary_attack_label,
    prepare_dataset_frame,
    validate_schema_compatibility,
)
from app.ml.registry import LoadedModelBundle

_DEFAULT_DRIFT_FEATURES: tuple[str, ...] = (
    "duration_sec",
    "total_packets",
    "total_bytes",
    "packets_per_sec",
    "bytes_per_sec",
    "pkt_size_mean",
    "iat_mean",
    "syn_flag_count",
)


@dataclass(slots=True)
class ComprehensiveEvalResult:
    """Structured Phase 9.1 evaluation output separating raw scores, calibration, and drift."""

    sample_count: int
    decision_threshold: float | None
    calibrated_used: bool
    calibration_method: str
    metrics: dict[str, Any]
    fp_fn_analysis: dict[str, Any]
    imbalance_analysis: dict[str, Any]
    leakage_audit: dict[str, Any]
    drift_summary: dict[str, Any]
    score_samples: list[dict[str, Any]]


def _binary_ece_and_bins(
    y_true_bin: np.ndarray,
    probs: np.ndarray,
    *,
    n_bins: int = 10,
) -> tuple[float, list[dict[str, float | int]]]:
    """Compute Expected Calibration Error (ECE) and reliability curve bins."""
    if len(y_true_bin) == 0:
        return 0.0, []
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    bins_out: list[dict[str, float | int]] = []
    n = float(len(y_true_bin))
    for i in range(n_bins):
        lo, hi = float(edges[i]), float(edges[i + 1])
        mask = (probs >= lo) & (probs <= hi if i == n_bins - 1 else probs < hi)
        cnt = int(mask.sum())
        if cnt == 0:
            continue
        conf = float(probs[mask].mean())
        acc = float(y_true_bin[mask].mean())
        ece += (cnt / n) * abs(acc - conf)
        bins_out.append(
            {
                "bin_low": round(lo, 2),
                "bin_high": round(hi, 2),
                "count": cnt,
                "mean_confidence": round(conf, 4),
                "empirical_rate": round(acc, 4),
            }
        )
    return round(float(ece), 4), bins_out


def _compute_psi(ref_vals: np.ndarray, cur_vals: np.ndarray, *, bins: int = 10) -> float | None:
    """Compute Population Stability Index between reference and target numeric arrays."""
    ref = ref_vals[np.isfinite(ref_vals)]
    cur = cur_vals[np.isfinite(cur_vals)]
    if len(ref) < 20 or len(cur) < 20:
        return None
    quantiles = np.linspace(0.0, 1.0, bins + 1)
    edges = np.unique(np.quantile(ref, quantiles))
    if len(edges) < 3:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf
    ref_counts, _ = np.histogram(ref, bins=edges)
    cur_counts, _ = np.histogram(cur, bins=edges)
    eps = 1e-6
    ref_pct = np.clip(ref_counts / max(1, len(ref)), eps, None)
    cur_pct = np.clip(cur_counts / max(1, len(cur)), eps, None)
    psi = float(np.sum((cur_pct - ref_pct) * np.log(cur_pct / ref_pct)))
    return round(max(0.0, psi), 4)


def compute_feature_and_prediction_drift(
    x_target: pd.DataFrame,
    *,
    x_reference: pd.DataFrame | None = None,
    ref_scores: np.ndarray | None = None,
    target_scores: np.ndarray | None = None,
) -> dict[str, Any]:
    """Measure feature & score drift cleanly; returns unavailable when baseline missing."""
    if x_reference is None or len(x_reference) < 20 or len(x_target) < 20:
        return {
            "drift_status": "unavailable",
            "overall_psi": None,
            "max_psi": None,
            "score_psi": None,
            "note": (
                "Reference baseline (<20 rows) unavailable; PSI/KS statistical drift "
                "cannot be computed without reference capture data."
            ),
            "feature_shifts": [],
        }

    shifts: list[dict[str, Any]] = []
    psis: list[float] = []
    for col in _DEFAULT_DRIFT_FEATURES:
        if col not in x_reference.columns or col not in x_target.columns:
            continue
        ref_arr = pd.to_numeric(x_reference[col], errors="coerce").to_numpy(dtype=float)
        cur_arr = pd.to_numeric(x_target[col], errors="coerce").to_numpy(dtype=float)
        psi = _compute_psi(ref_arr, cur_arr)
        ref_clean = ref_arr[np.isfinite(ref_arr)]
        cur_clean = cur_arr[np.isfinite(cur_arr)]
        ks_stat: float | None = None
        ks_p: float | None = None
        mean_z: float | None = None
        if len(ref_clean) >= 20 and len(cur_clean) >= 20:
            ks_res = ks_2samp(ref_clean, cur_clean)
            ks_stat = round(float(ks_res.statistic), 4)
            ks_p = round(float(ks_res.pvalue), 6)
            ref_std = float(np.std(ref_clean))
            mean_z = round(
                abs(float(np.mean(cur_clean)) - float(np.mean(ref_clean))) / max(1e-6, ref_std),
                4,
            )
        if psi is not None:
            psis.append(psi)
        shifts.append(
            {
                "feature": col,
                "psi": psi,
                "ks_statistic": ks_stat,
                "ks_pvalue": ks_p,
                "mean_z_shift": mean_z,
                "severity": (
                    "significant_drift"
                    if (psi or 0.0) >= 0.25
                    else ("moderate_shift" if (psi or 0.0) >= 0.10 else "stable")
                ),
            }
        )

    score_psi: float | None = None
    if ref_scores is not None and target_scores is not None:
        score_psi = _compute_psi(ref_scores, target_scores)

    overall = round(float(np.mean(psis)), 4) if psis else None
    max_psi = round(float(np.max(psis)), 4) if psis else None
    if overall is None:
        status = "unavailable"
    elif (max_psi or 0.0) >= 0.25 or overall >= 0.20:
        status = "significant_drift"
    elif (max_psi or 0.0) >= 0.10 or overall >= 0.10:
        status = "moderate_shift"
    else:
        status = "stable"

    shifts.sort(key=lambda item: float(item.get("psi") or -1.0), reverse=True)
    return {
        "drift_status": status,
        "overall_psi": overall,
        "max_psi": max_psi,
        "score_psi": score_psi,
        "note": (
            "Computed statistical PSI and two-sample Kolmogorov-Smirnov drift across "
            "canonical aegis.flow.v1 traffic features."
        ),
        "feature_shifts": shifts,
    }


def _row_hashes(df: pd.DataFrame) -> set[str]:
    hashes: set[str] = set()
    limit = min(len(df), 25_000)
    subset = df.iloc[:limit]
    for row in subset.itertuples(index=False, name=None):
        hashes.add(hashlib.blake2b(repr(row).encode("utf-8", "ignore"), digest_size=8).hexdigest())
    return hashes


def _build_fp_fn_analysis(
    *,
    x_df: pd.DataFrame,
    y_true_labels: np.ndarray,
    y_pred_labels: np.ndarray,
    raw_scores: np.ndarray | None,
    threshold: float | None,
    positive_label: str | None,
) -> dict[str, Any]:
    """Compute false-positive and false-negative breakdowns with top feature drivers."""
    fp_mask = np.zeros(len(y_true_labels), dtype=bool)
    fn_mask = np.zeros(len(y_true_labels), dtype=bool)
    benign_set = {"BENIGN", "NORMAL"}

    for idx in range(len(y_true_labels)):
        yt = str(y_true_labels[idx])
        yp = str(y_pred_labels[idx])
        if yt == yp:
            continue
        yt_ben = yt.upper() in benign_set
        yp_ben = yp.upper() in benign_set
        if yt_ben and not yp_ben:
            fp_mask[idx] = True
        elif not yt_ben and yp_ben:
            fn_mask[idx] = True
        elif positive_label:
            if yp == positive_label and yt != positive_label:
                fp_mask[idx] = True
            elif yt == positive_label and yp != positive_label:
                fn_mask[idx] = True

    fp_count = int(fp_mask.sum())
    fn_count = int(fn_mask.sum())
    neg_total = sum(1 for y in y_true_labels if str(y).upper() in benign_set)
    pos_total = len(y_true_labels) - neg_total
    fpr = round(fp_count / neg_total, 4) if neg_total > 0 else None
    fnr = round(fn_count / pos_total, 4) if pos_total > 0 else None

    proto_errors: dict[str, dict[str, int]] = {}
    if "protocol" in x_df.columns:
        protos = x_df["protocol"].astype(str).to_numpy()
        for idx in np.where(fp_mask | fn_mask)[0]:
            proto = protos[idx]
            bucket = proto_errors.setdefault(proto, {"fp": 0, "fn": 0})
            if fp_mask[idx]:
                bucket["fp"] += 1
            else:
                bucket["fn"] += 1

    def _top_examples(mask: np.ndarray, kind: str) -> list[dict[str, Any]]:
        idxs = np.where(mask)[0][:10]
        out: list[dict[str, Any]] = []
        for idx in idxs:
            score_val = float(raw_scores[idx]) if raw_scores is not None else None
            margin = (
                round(score_val - float(threshold), 4)
                if (score_val is not None and threshold is not None)
                else None
            )
            out.append(
                {
                    "row_index": int(idx),
                    "error_type": kind,
                    "true_label": str(y_true_labels[idx]),
                    "predicted_label": str(y_pred_labels[idx]),
                    "protocol": str(x_df.iloc[idx].get("protocol", "UNKNOWN")),
                    "src_port": int(x_df.iloc[idx].get("src_port", 0) or 0),
                    "dst_port": int(x_df.iloc[idx].get("dst_port", 0) or 0),
                    "raw_score": round(score_val, 4) if score_val is not None else None,
                    "threshold_margin": margin,
                }
            )
        return out

    return {
        "false_positives": fp_count,
        "false_negatives": fn_count,
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "errors_by_protocol": proto_errors,
        "sample_false_positives": _top_examples(fp_mask, "FP"),
        "sample_false_negatives": _top_examples(fn_mask, "FN"),
    }


def _explain_threshold_decision(
    *,
    score: float | None,
    threshold: float | None,
    predicted_label: str,
    calibrated: bool,
    score_semantics: str,
) -> str:
    if score is None:
        return f"Predicted '{predicted_label}' from discrete classifier output."
    if threshold is None:
        return (
            f"Predicted '{predicted_label}' with {score_semantics}={score:.4f} "
            f"(no binary threshold override)."
        )
    margin = score - threshold
    relation = ">=" if score >= threshold else "<"
    cal_label = "calibrated probability" if calibrated else score_semantics
    return (
        f"Predicted '{predicted_label}': {cal_label} {score:.4f} {relation} "
        f"threshold {threshold:.4f} (margin {margin:+.4f})."
    )


def evaluate_model_comprehensive(
    bundle: LoadedModelBundle,
    df_target: pd.DataFrame,
    *,
    dataset_key: str,
    dataset_name: str,
    label_column: str | None = None,
    custom_threshold: float | None = None,
    apply_platt_calibration: bool = False,
    df_reference: pd.DataFrame | None = None,
    ref_dataset_key: str | None = None,
    ref_label_column: str | None = None,
    cancel_event: Event | None = None,
) -> ComprehensiveEvalResult:
    """Evaluate a validated model thoroughly with calibration, FP/FN, imbalance, and drift."""
    validate_schema_compatibility(bundle.feature_columns, bundle.schema_version)

    x_target, y_raw, _groups, prep_report = prepare_dataset_frame(
        df_target,
        dataset_key=dataset_key,
        label_column=label_column,
        require_labels=True,
        cancel_event=cancel_event,
    )
    assert_no_forbidden_features(x_target.columns)
    if len(x_target) < 10:
        raise MLError(
            f"Dataset '{dataset_name}' has too few valid rows ({len(x_target)}) to audit."
        )

    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError("Comprehensive ML evaluation cancelled.")

    x_aligned = x_target[bundle.feature_columns].copy()
    x_tx = bundle.preprocessor.transform(x_aligned)

    # Align binary or native targets without inventing unsupported classes
    target_set = set(bundle.target_classes)
    raw_set = {str(v) for v in y_raw.unique()}
    if target_set == {"BENIGN", "ATTACK"} and not raw_set.issubset(target_set):
        eval_labels = np.array(
            [map_binary_attack_label(str(v), strict=False) for v in y_raw],
            dtype=object,
        )
    else:
        eval_labels = y_raw.astype(str).to_numpy()

    counts = pd.Series(eval_labels).value_counts().to_dict()
    total_cnt = len(eval_labels)
    max_cls = max(counts.values()) if counts else 0
    min_cls = min(counts.values()) if counts else 0
    imbalance_ratio = round(max_cls / min_cls, 2) if min_cls > 0 else None
    minority_pct = round((min_cls / total_cnt) * 100.0, 2) if total_cnt > 0 else 0.0
    imbalance_analysis = {
        "class_counts": {str(k): int(v) for k, v in counts.items()},
        "imbalance_ratio": imbalance_ratio,
        "minority_share_pct": minority_pct,
        "is_heavily_imbalanced": bool(imbalance_ratio is not None and imbalance_ratio >= 5.0),
    }

    # Optional leakage check vs reference training dataset
    x_ref_df: pd.DataFrame | None = None
    ref_scores: np.ndarray | None = None
    exact_overlap_rows = 0
    if df_reference is not None and ref_dataset_key is not None:
        x_ref_df, _y_ref, _g_ref, _ = prepare_dataset_frame(
            df_reference,
            dataset_key=ref_dataset_key,
            label_column=ref_label_column,
            require_labels=True,
            cancel_event=cancel_event,
        )
        overlap_set = _row_hashes(x_ref_df[bundle.feature_columns])
        tgt_hashes = _row_hashes(x_aligned)
        exact_overlap_rows = len(overlap_set & tgt_hashes)

    threshold = (
        float(custom_threshold)
        if custom_threshold is not None
        else (float(bundle.decision_threshold) if bundle.decision_threshold is not None else None)
    )

    calibrated_used = False
    calibration_method = "none"
    calibration_slice_count = 0
    eval_indices = np.arange(len(x_aligned))
    brier: float | None = None
    ece: float | None = None
    reliability_bins: list[dict[str, float | int]] = []
    raw_scores: np.ndarray | None = None
    calibrated_scores: np.ndarray | None = None
    metrics: dict[str, Any] = {}
    y_pred_labels: np.ndarray
    score_semantics = "uncalibrated_model_score"
    positive_label: str | None = None

    if bundle.model_type == "anomaly_detection":
        # IsolationForest outputs are outlier scores — NEVER misrepresent as probabilities
        score_semantics = "uncalibrated_anomaly_score"
        calibration_method = "unsupported_anomaly_score"
        raw_scores = -bundle.estimator.score_samples(x_tx)
        if x_ref_df is not None and len(x_ref_df) >= 20:
            x_ref_tx = bundle.preprocessor.transform(x_ref_df[bundle.feature_columns])
            ref_scores = -bundle.estimator.score_samples(x_ref_tx)
        effective_thresh = threshold if threshold is not None else 0.5
        preds_bin = (raw_scores >= effective_thresh).astype(int)
        y_pred_labels = np.where(preds_bin == 1, "ATTACK", "BENIGN")
        y_true_bin = np.array(
            [0 if str(v).upper() in {"BENIGN", "NORMAL"} else 1 for v in eval_labels], dtype=int
        )
        metrics = evaluate_supervised_split(
            y_true_bin,
            preds_bin,
            None,
            class_names=["BENIGN", "ATTACK"],
            decision_threshold=effective_thresh,
        )
        positive_label = "ATTACK"
    else:
        score_semantics = "predicted_class_probability"
        if not hasattr(bundle.estimator, "predict_proba"):
            raise MLError(f"Estimator '{bundle.algorithm}' does not expose predict_proba().")
        proba = bundle.estimator.predict_proba(x_tx)
        if x_ref_df is not None and len(x_ref_df) >= 20:
            x_ref_tx = bundle.preprocessor.transform(x_ref_df[bundle.feature_columns])
            ref_proba = bundle.estimator.predict_proba(x_ref_tx)
            ref_scores = ref_proba[:, 1] if ref_proba.shape[1] == 2 else ref_proba.max(axis=1)

        if len(bundle.target_classes) == 2 and proba.shape[1] == 2:
            pos_idx = 1
            for cand in ("ATTACK", "Bot", "DDoS"):
                if cand in bundle.target_classes:
                    pos_idx = bundle.target_classes.index(cand)
                    break
            positive_label = bundle.target_classes[pos_idx]
            neg_label = bundle.target_classes[1 - pos_idx]
            full_raw_scores = proba[:, pos_idx].astype(float)
            full_y_true_bin = np.array([1 if str(v) == positive_label else 0 for v in eval_labels])

            if (
                apply_platt_calibration
                and len(full_y_true_bin) >= 40
                and len(np.unique(full_y_true_bin)) == 2
            ):
                # Stratified disjoint holdout calibration: fit on 30%, evaluate strictly on 70%
                cal_idx, hold_idx = train_test_split(
                    np.arange(len(full_y_true_bin)),
                    test_size=0.70,
                    stratify=full_y_true_bin,
                    random_state=42,
                )
                if len(np.unique(full_y_true_bin[cal_idx])) == 2:
                    lr = LogisticRegression(max_iter=500, random_state=42)
                    lr.fit(full_raw_scores[cal_idx].reshape(-1, 1), full_y_true_bin[cal_idx])
                    eval_indices = np.sort(hold_idx)
                    calibration_slice_count = int(len(cal_idx))
                    calibrated_scores = lr.predict_proba(
                        full_raw_scores[eval_indices].reshape(-1, 1)
                    )[:, 1]
                    calibrated_used = True
                    calibration_method = "platt_sigmoid_disjoint_holdout"

            raw_scores = full_raw_scores[eval_indices]
            y_true_bin = full_y_true_bin[eval_indices]
            eval_labels_sub = eval_labels[eval_indices]
            active_probs = calibrated_scores if calibrated_scores is not None else raw_scores

            brier = round(float(brier_score_loss(y_true_bin, active_probs)), 4)
            ece, reliability_bins = _binary_ece_and_bins(y_true_bin, active_probs)

            effective_thresh = threshold if threshold is not None else 0.5
            threshold = effective_thresh
            preds_bin = (active_probs >= effective_thresh).astype(int)
            y_pred_labels = np.where(preds_bin == 1, positive_label, neg_label)

            y_true_ordered = np.array([0 if str(v) == neg_label else 1 for v in eval_labels_sub])
            proba_ordered = np.column_stack([1.0 - active_probs, active_probs])
            metrics = evaluate_supervised_split(
                y_true_ordered,
                preds_bin,
                proba_ordered,
                class_names=[neg_label, positive_label],
                decision_threshold=effective_thresh,
            )
            eval_labels = eval_labels_sub
            x_aligned = x_aligned.iloc[eval_indices].reset_index(drop=True)
        else:
            raw_scores = proba.max(axis=1).astype(float)
            pred_indices = proba.argmax(axis=1)
            y_pred_labels = np.array([bundle.target_classes[i] for i in pred_indices])
            cls_to_idx = {name: i for i, name in enumerate(bundle.target_classes)}
            unknown_mask = np.array([str(v) not in cls_to_idx for v in eval_labels], dtype=bool)
            if unknown_mask.any():
                # Map overlapping classes only; fail if dataset has fewer than 5 matching labels
                known_idx = np.where(~unknown_mask)[0]
                if len(known_idx) < 5:
                    raise MLError(
                        "Target dataset labels do not overlap trained multiclass model classes."
                    )
                y_true_idx = np.array([cls_to_idx[str(eval_labels[i])] for i in known_idx])
                y_pred_known = pred_indices[known_idx]
                proba_known = proba[known_idx]
            else:
                y_true_idx = np.array([cls_to_idx[str(v)] for v in eval_labels])
                y_pred_known = pred_indices
                proba_known = proba
            metrics = evaluate_supervised_split(
                y_true_idx,
                y_pred_known,
                proba_known,
                class_names=list(bundle.target_classes),
                decision_threshold=threshold,
            )
            calibration_method = "multiclass_softmax_unmodified"

    fp_fn = _build_fp_fn_analysis(
        x_df=x_aligned,
        y_true_labels=eval_labels,
        y_pred_labels=y_pred_labels,
        raw_scores=raw_scores,
        threshold=threshold,
        positive_label=positive_label,
    )
    drift = compute_feature_and_prediction_drift(
        x_aligned,
        x_reference=x_ref_df[bundle.feature_columns] if x_ref_df is not None else None,
        ref_scores=ref_scores,
        target_scores=raw_scores,
    )

    leakage_audit = {
        "forbidden_features_excluded": True,
        "preprocessing_refit_on_target": False,
        "calibration_holdout_disjoint": True,
        "calibration_slice_count": calibration_slice_count,
        "evaluated_holdout_count": int(len(x_aligned)),
        "exact_row_overlap_with_reference": exact_overlap_rows,
        "leakage_passed": exact_overlap_rows == 0,
        "preprocessing_audit": prep_report.get("preprocessing_audit", {}),
    }

    samples: list[dict[str, Any]] = []
    for idx in range(min(25, len(x_aligned))):
        r_score = float(raw_scores[idx]) if raw_scores is not None else None
        c_score = float(calibrated_scores[idx]) if calibrated_scores is not None else None
        used_score = c_score if c_score is not None else r_score
        samples.append(
            {
                "row_index": idx,
                "true_label": str(eval_labels[idx]),
                "predicted_label": str(y_pred_labels[idx]),
                "raw_score": round(r_score, 4) if r_score is not None else None,
                "calibrated_score": round(c_score, 4) if c_score is not None else None,
                "threshold": threshold,
                "explanation": _explain_threshold_decision(
                    score=used_score,
                    threshold=threshold,
                    predicted_label=str(y_pred_labels[idx]),
                    calibrated=calibrated_used,
                    score_semantics=score_semantics,
                ),
            }
        )

    metrics["brier_score"] = brier
    metrics["ece_score"] = ece
    metrics["reliability_bins"] = reliability_bins
    metrics["score_semantics"] = score_semantics
    metrics["calibration_note"] = (
        f"Calibration method: {calibration_method}"
        if calibrated_used
        else (
            "Raw anomaly decision scores are NOT calibrated probabilities."
            if bundle.model_type == "anomaly_detection"
            else "Using raw estimator probabilities."
        )
    )

    return ComprehensiveEvalResult(
        sample_count=int(len(x_aligned)),
        decision_threshold=threshold,
        calibrated_used=calibrated_used,
        calibration_method=calibration_method,
        metrics=metrics,
        fp_fn_analysis=fp_fn,
        imbalance_analysis=imbalance_analysis,
        leakage_audit=leakage_audit,
        drift_summary=drift,
        score_samples=samples,
    )


def summarize_numeric_feature_profile(x_df: pd.DataFrame) -> dict[str, dict[str, float]]:
    """Compute lightweight mean/std summary across canonical numeric flow features."""
    profile: dict[str, dict[str, float]] = {}
    for col in NUMERIC_FLOW_FEATURES:
        if col not in x_df.columns:
            continue
        vals = pd.to_numeric(x_df[col], errors="coerce").dropna().to_numpy(dtype=float)
        if len(vals) == 0:
            continue
        profile[col] = {
            "mean": round(float(np.mean(vals)), 4),
            "std": round(float(np.std(vals)), 4),
        }
    return profile
