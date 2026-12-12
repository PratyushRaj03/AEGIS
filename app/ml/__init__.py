"""Machine learning preprocessing, leakage-safe splitting, training, evaluation, and registry."""

from app.ml.evaluator import (
    evaluate_anomaly_split,
    evaluate_supervised_split,
    extract_feature_importance,
    select_binary_validation_threshold,
)
from app.ml.feature_pipeline import (
    ALL_FLOW_FEATURE_COLUMNS,
    CATEGORICAL_FLOW_FEATURES,
    NUMERIC_FLOW_FEATURES,
    assert_no_forbidden_features,
    build_sklearn_preprocessor,
    extract_features_from_network_flows,
    prepare_dataset_frame,
    validate_schema_compatibility,
)
from app.ml.registry import (
    LoadedModelBundle,
    ModelRegistry,
    predict_with_bundle,
)
from app.ml.splitting import LeakageAuditReport, LeakageSafeSplitter, SplitBundle
from app.ml.trainer import (
    SUPPORTED_ALGORITHMS,
    TrainingConfig,
    TrainingRunResult,
    train_ml_pipeline,
)

__all__ = [
    "ALL_FLOW_FEATURE_COLUMNS",
    "CATEGORICAL_FLOW_FEATURES",
    "LeakageAuditReport",
    "LeakageSafeSplitter",
    "LoadedModelBundle",
    "ModelRegistry",
    "NUMERIC_FLOW_FEATURES",
    "SUPPORTED_ALGORITHMS",
    "SplitBundle",
    "TrainingConfig",
    "TrainingRunResult",
    "assert_no_forbidden_features",
    "build_sklearn_preprocessor",
    "evaluate_anomaly_split",
    "evaluate_supervised_split",
    "extract_feature_importance",
    "extract_features_from_network_flows",
    "predict_with_bundle",
    "prepare_dataset_frame",
    "select_binary_validation_threshold",
    "train_ml_pipeline",
    "validate_schema_compatibility",
]
