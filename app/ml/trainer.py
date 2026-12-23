"""CPU-friendly Scikit-learn training orchestrator for supervised and anomaly ML."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Event
from typing import Any, Literal

import numpy as np
import pandas as pd
from pydantic import BaseModel, Field
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
    RandomForestClassifier,
)
from sklearn.preprocessing import LabelEncoder

from app.core.exceptions import MLError, WorkerCancelledError
from app.ml.evaluator import (
    evaluate_anomaly_split,
    evaluate_supervised_split,
    extract_feature_importance,
    select_binary_validation_threshold,
)
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    NUMERIC_FLOW_FEATURES,
    PORT_AGNOSTIC_FEATURE_COLUMNS,
    PORT_AGNOSTIC_NUMERIC_FEATURES,
    build_sklearn_preprocessor,
    get_transformed_feature_names,
    prepare_dataset_frame,
)
from app.ml.splitting import LeakageAuditReport, LeakageSafeSplitter
from app.schemas.flow_schema import FLOW_SCHEMA_VERSION

AlgorithmName = Literal[
    "random_forest",
    "extra_trees",
    "hist_gradient_boosting",
    "isolation_forest",
]
ModelType = Literal["supervised", "anomaly_detection"]

SUPPORTED_ALGORITHMS: dict[str, dict[str, str]] = {
    "random_forest": {
        "label": "Random Forest Classifier",
        "model_type": "supervised",
        "description": "Balanced bagging ensemble for multi-class or binary threat classification.",
    },
    "extra_trees": {
        "label": "Extra Trees Classifier",
        "model_type": "supervised",
        "description": "Randomized tree ensemble reducing variance on correlated flow statistics.",
    },
    "hist_gradient_boosting": {
        "label": "HistGradientBoosting Classifier",
        "model_type": "supervised",
        "description": "Fast CPU histogram gradient boosting with native missing-value support.",
    },
    "isolation_forest": {
        "label": "Isolation Forest (Anomaly Detection)",
        "model_type": "anomaly_detection",
        "description": (
            "Unsupervised anomaly scorer identifying flows deviating from normal traffic."
        ),
    },
}


class TrainingConfig(BaseModel):
    """Validated ML training hyperparameters and splitting rules."""

    model_name: str = Field(default="aegis_flow_classifier", min_length=2, max_length=64)
    algorithm: AlgorithmName = "random_forest"
    random_seed: int = Field(default=42, ge=0, le=999_999)
    test_size: float = Field(default=0.20, ge=0.05, le=0.40)
    val_size: float = Field(default=0.15, ge=0.05, le=0.40)
    split_strategy: Literal["auto", "group_stratified", "stratified", "time_ordered"] = "auto"
    feature_set: Literal["all_24", "port_agnostic_22"] = "all_24"
    scaler_type: Literal["none", "standard", "robust"] = "none"
    label_mapping_mode: Literal["preserve", "binary_attack"] = "preserve"
    strict_label_map: bool = False
    deduplicate_before_split: bool = True
    scale_numeric: bool = False
    use_class_weight_balanced: bool = True
    n_estimators: int = Field(default=150, ge=10, le=500)
    max_depth: int | None = Field(default=16, ge=2, le=64)
    min_samples_leaf: int = Field(default=1, ge=1, le=200)
    learning_rate: float = Field(default=0.08, ge=0.005, le=0.5)
    l2_regularization: float = Field(default=0.0, ge=0.0, le=10.0)
    max_iter: int = Field(default=150, ge=20, le=500)
    contamination: float = Field(default=0.05, ge=0.001, le=0.49)

    @property
    def model_type(self) -> ModelType:
        """Infer supervised vs anomaly detection from selected algorithm."""
        return "anomaly_detection" if self.algorithm == "isolation_forest" else "supervised"


@dataclass(slots=True)
class TrainingRunResult:
    """Complete output of an ML training and evaluation run."""

    config: TrainingConfig
    schema_version: str
    feature_columns: list[str]
    target_classes: list[str]
    class_distribution: dict[str, int]
    dataset_rows_used: int
    train_duration_sec: float
    eval_duration_sec: float
    preprocessor: Any
    estimator: Any
    label_encoder: LabelEncoder | None
    decision_threshold: float | None
    train_metrics: dict[str, Any]
    val_metrics: dict[str, Any]
    test_metrics: dict[str, Any]
    feature_importance: list[dict[str, Any]]
    leakage_audit: LeakageAuditReport
    schema_report: dict[str, Any]
    training_notes: list[str]


def _check_cancel(cancel_event: Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise WorkerCancelledError("ML training cancelled by user.")


def _build_estimator(config: TrainingConfig) -> Any:
    cw = "balanced" if config.use_class_weight_balanced else None
    if config.algorithm == "random_forest":
        return RandomForestClassifier(
            n_estimators=config.n_estimators,
            max_depth=config.max_depth,
            min_samples_leaf=config.min_samples_leaf,
            class_weight=cw,
            random_state=config.random_seed,
            n_jobs=1,
        )
    if config.algorithm == "extra_trees":
        return ExtraTreesClassifier(
            n_estimators=config.n_estimators,
            max_depth=config.max_depth,
            min_samples_leaf=config.min_samples_leaf,
            class_weight=cw,
            random_state=config.random_seed,
            n_jobs=1,
        )
    if config.algorithm == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(
            max_iter=config.max_iter,
            learning_rate=config.learning_rate,
            max_depth=config.max_depth,
            min_samples_leaf=max(20, config.min_samples_leaf),
            l2_regularization=config.l2_regularization,
            class_weight=cw,
            random_state=config.random_seed,
        )
    return IsolationForest(
        n_estimators=config.n_estimators,
        contamination=config.contamination,
        random_state=config.random_seed,
        n_jobs=1,
    )


def train_ml_pipeline(
    df: pd.DataFrame,
    *,
    dataset_key: str,
    config: TrainingConfig,
    label_column: str | None = None,
    progress_callback: Callable[[int, str], None] | None = None,
    cancel_event: Event | None = None,
) -> TrainingRunResult:
    """Execute leakage-safe splitting, train-only preprocessing, model training, and evaluation."""
    _check_cancel(cancel_event)
    if progress_callback:
        progress_callback(10, "Mapping dataset to aegis.flow.v1 schema...")

    is_supervised = config.model_type == "supervised"
    x_df, y_series, group_series, schema_report = prepare_dataset_frame(
        df,
        dataset_key=dataset_key,
        label_column=label_column,
        require_labels=is_supervised,
        label_mapping_mode=config.label_mapping_mode,
        strict_label_map=config.strict_label_map,
        cancel_event=cancel_event,
    )
    _check_cancel(cancel_event)

    class_dist: dict[str, int] = {}
    if y_series is not None:
        vc = y_series.dropna().astype(str).value_counts()
        class_dist = {str(k): int(v) for k, v in vc.items()}

    if is_supervised:
        if y_series is None or len(class_dist) < 2:
            if class_dist:
                only_label, only_count = next(iter(class_dist.items()))
                raise MLError(
                    "Supervised threat classification requires at least 2 distinct label classes "
                    f"in the dataset (found only 1 class: '{only_label}' across {only_count:,} "
                    "rows). Baseline-only captures (such as CICIDS2017 Monday traffic) contain "
                    "no attack examples to separate classes. Use a dataset with both benign and "
                    "attack labels for supervised training, or switch Model Type to Unsupervised "
                    "Anomaly Detection (Isolation Forest)."
                )
            raise MLError(
                "Supervised threat classification requires at least 2 distinct label classes "
                f"in the dataset (found {len(class_dist)})."
            )
        if min(class_dist.values()) < 2:
            raise MLError(
                "Each class must contain at least 2 samples to participate in supervised splits."
            )

    if progress_callback:
        progress_callback(25, "Running leakage-safe train/val/test split...")

    selected_feature_cols = (
        list(PORT_AGNOSTIC_FEATURE_COLUMNS)
        if config.feature_set == "port_agnostic_22"
        else list(ALL_FLOW_FEATURE_COLUMNS)
    )
    selected_numeric = (
        PORT_AGNOSTIC_NUMERIC_FEATURES
        if config.feature_set == "port_agnostic_22"
        else NUMERIC_FLOW_FEATURES
    )

    ts_col = next((c for c in df.columns if str(c).strip() == "Timestamp"), None)
    retained_indices = schema_report.get("retained_row_indices")
    timestamps_series = None
    if ts_col is not None:
        if len(df) == len(x_df):
            timestamps_series = df[ts_col].reset_index(drop=True)
        elif isinstance(retained_indices, list) and len(retained_indices) == len(x_df):
            timestamps_series = df[ts_col].iloc[retained_indices].reset_index(drop=True)

    splitter = LeakageSafeSplitter(
        test_size=config.test_size,
        val_size=config.val_size,
        random_state=config.random_seed,
        strategy=config.split_strategy,
        deduplicate_before_split=config.deduplicate_before_split,
    )
    splits = splitter.split(
        x_df[selected_feature_cols],
        y_series,
        groups=group_series,
        timestamps=timestamps_series,
    )
    _check_cancel(cancel_event)

    # Fit preprocessing strictly on X_train only
    if progress_callback:
        progress_callback(40, "Fitting preprocessing pipeline on training split only...")
    preprocessor = build_sklearn_preprocessor(
        numeric_features=selected_numeric,
        scale_numeric=config.scale_numeric,
        scaler_type=config.scaler_type,
    )
    x_train_t = preprocessor.fit_transform(splits.X_train)
    x_val_t = preprocessor.transform(splits.X_val)
    x_test_t = preprocessor.transform(splits.X_test)
    transformed_names = get_transformed_feature_names(preprocessor)

    notes: list[str] = list(splits.audit.notes)
    estimator = _build_estimator(config)

    if progress_callback:
        progress_callback(55, f"Training {config.algorithm} ({config.model_type})...")

    t0 = time.perf_counter()
    label_encoder: LabelEncoder | None = None
    target_classes: list[str] = []
    decision_threshold: float | None = None

    if is_supervised:
        assert splits.y_train is not None and splits.y_val is not None and splits.y_test is not None
        label_encoder = LabelEncoder()
        # Fit label encoder on full valid label vocabulary? Wait: fit on y_train classes!
        # Any unseen label in val/test would fail transform cleanly or be flagged.
        y_train_enc = label_encoder.fit_transform(splits.y_train.astype(str))
        target_classes = [str(c) for c in label_encoder.classes_]

        unseen_val = set(splits.y_val.astype(str)) - set(target_classes)
        unseen_test = set(splits.y_test.astype(str)) - set(target_classes)
        if unseen_val or unseen_test:
            raise MLError(
                "Validation or test split contains class labels absent from training split: "
                f"val={sorted(unseen_val)}, test={sorted(unseen_test)}."
            )
        y_val_enc = label_encoder.transform(splits.y_val.astype(str))
        y_test_enc = label_encoder.transform(splits.y_test.astype(str))

        estimator.fit(x_train_t, y_train_enc)
        train_duration = round(time.perf_counter() - t0, 4)
        _check_cancel(cancel_event)

        if progress_callback:
            progress_callback(78, "Evaluating train, validation, and held-out test splits...")

        e0 = time.perf_counter()
        has_proba = hasattr(estimator, "predict_proba")
        tr_proba = estimator.predict_proba(x_train_t) if has_proba else None
        va_proba = estimator.predict_proba(x_val_t) if has_proba else None
        te_proba = estimator.predict_proba(x_test_t) if has_proba else None

        if len(target_classes) == 2 and va_proba is not None:
            # Determine non-BENIGN positive index if BENIGN is present
            pos_idx = 0 if target_classes[1] == "BENIGN" else 1
            decision_threshold = select_binary_validation_threshold(
                (y_val_enc == pos_idx).astype(int),
                np.column_stack([1.0 - va_proba[:, pos_idx], va_proba[:, pos_idx]]),
                positive_idx=1,
            )
            tr_pred = np.where(tr_proba[:, pos_idx] >= decision_threshold, pos_idx, 1 - pos_idx)
            va_pred = np.where(va_proba[:, pos_idx] >= decision_threshold, pos_idx, 1 - pos_idx)
            te_pred = np.where(te_proba[:, pos_idx] >= decision_threshold, pos_idx, 1 - pos_idx)
            notes.append(
                f"Binary threshold ({decision_threshold}) tuned on validation split only; "
                "test split remained untouched during selection."
            )
        else:
            tr_pred = estimator.predict(x_train_t)
            va_pred = estimator.predict(x_val_t)
            te_pred = estimator.predict(x_test_t)

        train_metrics = evaluate_supervised_split(
            y_train_enc,
            tr_pred,
            tr_proba,
            class_names=target_classes,
            decision_threshold=decision_threshold,
        )
        val_metrics = evaluate_supervised_split(
            y_val_enc,
            va_pred,
            va_proba,
            class_names=target_classes,
            decision_threshold=decision_threshold,
        )
        test_metrics = evaluate_supervised_split(
            y_test_enc,
            te_pred,
            te_proba,
            class_names=target_classes,
            decision_threshold=decision_threshold,
        )
        feat_importance = extract_feature_importance(
            estimator,
            transformed_names,
            x_val_transformed=x_val_t,
            y_val_encoded=y_val_enc,
            random_state=config.random_seed,
        )
        eval_duration = round(time.perf_counter() - e0, 4)

    else:
        # Unsupervised Isolation Forest anomaly detection
        target_classes = ["NORMAL", "ANOMALOUS"]
        decision_threshold = 0.0
        fit_matrix = x_train_t
        if splits.y_train is not None:
            benign_mask = splits.y_train.astype(str).str.upper() == "BENIGN"
            if int(benign_mask.sum()) >= 10:
                fit_matrix = x_train_t[benign_mask.to_numpy()]
                notes.append(
                    f"IsolationForest fitted solely on {len(fit_matrix)} BENIGN training flows."
                )
            else:
                notes.append(
                    "Fewer than 10 BENIGN training rows; IsolationForest fitted on full X_train."
                )
        else:
            notes.append("Unlabeled dataset; IsolationForest fitted on full X_train distribution.")

        estimator.fit(fit_matrix)
        train_duration = round(time.perf_counter() - t0, 4)
        _check_cancel(cancel_event)

        if progress_callback:
            progress_callback(78, "Evaluating anomaly score distributions...")

        e0 = time.perf_counter()
        tr_scores = -estimator.decision_function(x_train_t)
        va_scores = -estimator.decision_function(x_val_t)
        te_scores = -estimator.decision_function(x_test_t)

        tr_raw = estimator.predict(x_train_t)
        va_raw = estimator.predict(x_val_t)
        te_raw = estimator.predict(x_test_t)

        train_metrics = evaluate_anomaly_split(
            tr_scores,
            tr_raw,
            y_true_labels=splits.y_train.astype(str).tolist()
            if splits.y_train is not None
            else None,
            score_threshold=0.0,
        )
        val_metrics = evaluate_anomaly_split(
            va_scores,
            va_raw,
            y_true_labels=splits.y_val.astype(str).tolist() if splits.y_val is not None else None,
            score_threshold=0.0,
        )
        test_metrics = evaluate_anomaly_split(
            te_scores,
            te_raw,
            y_true_labels=splits.y_test.astype(str).tolist() if splits.y_test is not None else None,
            score_threshold=0.0,
        )
        feat_importance = []
        eval_duration = round(time.perf_counter() - e0, 4)

    if progress_callback:
        progress_callback(92, "Finalizing experiment metrics and artifact bundle...")

    return TrainingRunResult(
        config=config,
        schema_version=FLOW_SCHEMA_VERSION,
        feature_columns=selected_feature_cols,
        target_classes=target_classes,
        class_distribution=class_dist,
        dataset_rows_used=splits.audit.deduplicated_rows,
        train_duration_sec=train_duration,
        eval_duration_sec=eval_duration,
        preprocessor=preprocessor,
        estimator=estimator,
        label_encoder=label_encoder,
        decision_threshold=decision_threshold,
        train_metrics=train_metrics,
        val_metrics=val_metrics,
        test_metrics=test_metrics,
        feature_importance=feat_importance,
        leakage_audit=splits.audit,
        schema_report=schema_report,
        training_notes=notes,
    )
