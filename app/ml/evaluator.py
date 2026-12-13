"""Model evaluation metrics, threshold tuning (validation-only), and feature importance."""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def select_binary_validation_threshold(
    y_val_encoded: np.ndarray,
    y_val_proba: np.ndarray,
    positive_idx: int = 1,
) -> float:
    """Tune binary decision threshold solely on validation probabilities (never test)."""
    if y_val_proba.ndim != 2 or y_val_proba.shape[1] != 2:
        return 0.5
    pos_scores = y_val_proba[:, positive_idx]
    best_thresh = 0.5
    best_f1 = -1.0
    for thresh in np.linspace(0.15, 0.85, 29):
        preds = (pos_scores >= thresh).astype(int)
        score = float(f1_score(y_val_encoded, preds, zero_division=0))
        if score > best_f1:
            best_f1 = score
            best_thresh = float(thresh)
    return round(best_thresh, 4)


def evaluate_supervised_split(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_proba: np.ndarray | None,
    *,
    class_names: list[str],
    decision_threshold: float | None = None,
) -> dict[str, Any]:
    """Compute full classification report, confusion matrix, ROC-AUC, and PR-AUC."""
    labels_idx = list(range(len(class_names)))
    acc = float(accuracy_score(y_true, y_pred))
    prec_w = float(precision_score(y_true, y_pred, average="weighted", zero_division=0))
    rec_w = float(recall_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_w = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
    f1_m = float(f1_score(y_true, y_pred, average="macro", zero_division=0))

    raw_report = classification_report(
        y_true,
        y_pred,
        labels=labels_idx,
        target_names=class_names,
        output_dict=True,
        zero_division=0,
    )
    per_class: dict[str, dict[str, float | int]] = {}
    for cls_name in class_names:
        entry = raw_report.get(cls_name, {})
        per_class[cls_name] = {
            "precision": round(float(entry.get("precision", 0.0)), 4),
            "recall": round(float(entry.get("recall", 0.0)), 4),
            "f1_score": round(float(entry.get("f1-score", 0.0)), 4),
            "support": int(entry.get("support", 0)),
        }

    cm = confusion_matrix(y_true, y_pred, labels=labels_idx).tolist()

    roc_auc: float | None = None
    pr_auc: float | None = None
    auc_note = "Not computed"
    unique_true = np.unique(y_true)
    if y_proba is not None and len(unique_true) >= 2:
        try:
            if len(class_names) == 2 and y_proba.shape[1] == 2:
                roc_auc = round(float(roc_auc_score(y_true, y_proba[:, 1])), 4)
                pr_auc = round(float(average_precision_score(y_true, y_proba[:, 1])), 4)
                auc_note = "Binary ROC-AUC and PR-AUC computed from predicted probabilities."
            elif len(unique_true) == len(class_names):
                roc_auc = round(
                    float(roc_auc_score(y_true, y_proba, multi_class="ovr", average="macro")),
                    4,
                )
                y_bin = np.eye(len(class_names))[y_true]
                pr_auc = round(
                    float(average_precision_score(y_bin, y_proba, average="macro")),
                    4,
                )
                auc_note = "Multiclass OvR macro ROC-AUC and PR-AUC computed."
            else:
                auc_note = "Skipped ROC-AUC: not all target classes appear in this split."
        except Exception as exc:
            auc_note = f"ROC/PR-AUC unavailable: {exc}"
    else:
        auc_note = "Skipped ROC/PR-AUC: split contains fewer than 2 classes or lacks probabilities."

    return {
        "sample_count": int(len(y_true)),
        "accuracy": round(acc, 4),
        "precision_weighted": round(prec_w, 4),
        "recall_weighted": round(rec_w, 4),
        "f1_weighted": round(f1_w, 4),
        "f1_macro": round(f1_m, 4),
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "auc_note": auc_note,
        "decision_threshold": decision_threshold,
        "per_class": per_class,
        "confusion_matrix": {"labels": class_names, "matrix": cm},
    }


def evaluate_anomaly_split(
    anomaly_scores: np.ndarray,
    raw_predictions: np.ndarray,
    *,
    y_true_labels: list[str] | None = None,
    score_threshold: float = 0.0,
) -> dict[str, Any]:
    """Evaluate IsolationForest anomaly scores (higher score = more anomalous, not probability)."""
    n = int(len(anomaly_scores))
    is_anomalous = (raw_predictions == -1).astype(int)
    anomalous_count = int(is_anomalous.sum())
    anomaly_rate = round(anomalous_count / n, 4) if n > 0 else 0.0

    summary: dict[str, Any] = {
        "sample_count": n,
        "anomalous_count": anomalous_count,
        "normal_count": n - anomalous_count,
        "anomaly_rate": anomaly_rate,
        "score_min": round(float(np.min(anomaly_scores)), 4) if n else 0.0,
        "score_max": round(float(np.max(anomaly_scores)), 4) if n else 0.0,
        "score_mean": round(float(np.mean(anomaly_scores)), 4) if n else 0.0,
        "score_std": round(float(np.std(anomaly_scores)), 4) if n else 0.0,
        "score_p95": round(float(np.percentile(anomaly_scores, 95)), 4) if n else 0.0,
        "decision_threshold": score_threshold,
        "score_interpretation": (
            "Anomaly score (-decision_function): higher values indicate greater deviation from "
            "normal traffic; this is NOT a calibrated probability of an attack."
        ),
    }

    if y_true_labels is not None and len(y_true_labels) == n and n > 0:
        binary_true = np.array(
            [0 if str(lbl).strip().upper() == "BENIGN" else 1 for lbl in y_true_labels]
        )
        if len(np.unique(binary_true)) == 2:
            cm = confusion_matrix(binary_true, is_anomalous, labels=[0, 1]).tolist()
            summary.update(
                {
                    "accuracy": round(float(accuracy_score(binary_true, is_anomalous)), 4),
                    "precision_weighted": round(
                        float(precision_score(binary_true, is_anomalous, zero_division=0)), 4
                    ),
                    "recall_weighted": round(
                        float(recall_score(binary_true, is_anomalous, zero_division=0)), 4
                    ),
                    "f1_weighted": round(
                        float(f1_score(binary_true, is_anomalous, zero_division=0)), 4
                    ),
                    "roc_auc": round(float(roc_auc_score(binary_true, anomaly_scores)), 4),
                    "pr_auc": round(
                        float(average_precision_score(binary_true, anomaly_scores)), 4
                    ),
                    "confusion_matrix": {
                        "labels": ["BENIGN (0)", "ANOMALOUS/ATTACK (1)"],
                        "matrix": cm,
                    },
                }
            )
    return summary


def extract_feature_importance(
    estimator: Any,
    feature_names: list[str],
    *,
    x_val_transformed: np.ndarray | None = None,
    y_val_encoded: np.ndarray | None = None,
    random_state: int = 42,
) -> list[dict[str, float | str]]:
    """Extract model feature importances using native tree scores or validation permutation."""
    importances: np.ndarray | None = None
    method = "native_feature_importances"

    if hasattr(estimator, "feature_importances_"):
        importances = np.asarray(estimator.feature_importances_, dtype=float)
    elif x_val_transformed is not None and y_val_encoded is not None and len(y_val_encoded) >= 5:
        try:
            method = "validation_permutation_importance"
            perm = permutation_importance(
                estimator,
                x_val_transformed,
                y_val_encoded,
                n_repeats=5,
                random_state=random_state,
                n_jobs=1,
            )
            importances = np.asarray(perm.importances_mean, dtype=float)
        except Exception:
            importances = None

    if importances is None or len(importances) != len(feature_names):
        return []

    rows = [
        {"feature": name, "importance": round(float(val), 6), "method": method}
        for name, val in zip(feature_names, importances, strict=False)
    ]
    rows.sort(key=lambda item: abs(float(item["importance"])), reverse=True)
    return rows[:20]
