"""ORM models for ML experiments, trained model registry, and flow predictions."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_uid() -> str:
    return uuid4().hex


class MLExperiment(Base):
    """Tracks reproducible ML training, evaluation, and leakage-audit metadata."""

    __tablename__ = "ml_experiments"
    __table_args__ = (
        Index("ix_ml_experiments_algo_status", "algorithm", "status"),
        Index("ix_ml_experiments_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    experiment_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    dataset_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True, index=True
    )
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("processing_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )

    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)

    random_seed: Mapped[int] = mapped_column(Integer, nullable=False, default=42)
    split_strategy: Mapped[str] = mapped_column(String(64), nullable=False)
    preprocessing_config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    training_config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", index=True)
    train_duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    eval_duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    dataset_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    feature_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    class_distribution_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    train_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    val_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    test_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    feature_importance_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    leakage_audit_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    models: Mapped[list[TrainedModel]] = relationship(
        back_populates="experiment", cascade="all, delete-orphan"
    )


class TrainedModel(Base):
    """Registry entry for serialized ML model artifacts and compatibility metadata."""

    __tablename__ = "trained_models"
    __table_args__ = (
        Index("ix_trained_models_name_ver", "model_name", "model_version"),
        Index("ix_trained_models_validation", "validation_status", "is_active"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    experiment_id: Mapped[int] = mapped_column(
        ForeignKey("ml_experiments.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)

    artifact_path: Mapped[str] = mapped_column(Text, nullable=False)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    metadata_path: Mapped[str] = mapped_column(Text, nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)

    target_classes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    feature_columns_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="validated", index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    promotion_stage: Mapped[str] = mapped_column(String(32), nullable=False, default="candidate")
    is_calibrated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    calibration_method: Mapped[str | None] = mapped_column(String(32), nullable=True)
    custom_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    experiment: Mapped[MLExperiment] = relationship(back_populates="models")
    predictions: Mapped[list[FlowPrediction]] = relationship(
        back_populates="model", cascade="all, delete-orphan"
    )


class FlowPrediction(Base):
    """Stores traceable model inference outputs linked to persisted NetworkFlow rows."""

    __tablename__ = "flow_predictions"
    __table_args__ = (
        Index("ix_flow_predictions_flow_model", "flow_id", "model_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prediction_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    flow_id: Mapped[int] = mapped_column(
        ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_id: Mapped[int] = mapped_column(
        ForeignKey("trained_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    experiment_id: Mapped[int | None] = mapped_column(
        ForeignKey("ml_experiments.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evaluation_uid: Mapped[str | None] = mapped_column(String(36), nullable=True, index=True)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    model_type: Mapped[str] = mapped_column(String(32), nullable=False)
    predicted_class: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    anomaly_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    confidence_or_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    probabilities_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    schema_compatibility_ok: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    predicted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    model: Mapped[TrainedModel] = relationship(back_populates="predictions")


class CrossDatasetEvaluation(Base):
    """Persists leakage-free cross-dataset generalization experiments and shift audits."""

    __tablename__ = "cross_dataset_evaluations"
    __table_args__ = (
        Index("ix_cross_eval_status_created", "status", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evaluation_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    experiment_name: Mapped[str] = mapped_column(String(160), nullable=False)
    source_experiment_id: Mapped[int | None] = mapped_column(
        ForeignKey("ml_experiments.id", ondelete="SET NULL"), nullable=True
    )
    source_model_id: Mapped[int | None] = mapped_column(
        ForeignKey("trained_models.id", ondelete="SET NULL"), nullable=True
    )
    source_dataset_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True
    )
    external_dataset_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True
    )

    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_dataset_name: Mapped[str] = mapped_column(String(160), nullable=False)
    external_dataset_name: Mapped[str] = mapped_column(String(160), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", index=True)

    train_duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    eval_duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)

    label_mapping_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    in_domain_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    cross_metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    performance_delta_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    confusion_matrix_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    distribution_shift_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    leakage_audit_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    preprocessing_audit_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    limitations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class GeneralizationReportRecord(Base):
    """Persists Phase 3.5 ML generalization investigations and benchmark comparisons."""

    __tablename__ = "ml_generalization_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    dataset_a_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True
    )
    dataset_b_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True
    )
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="completed")
    report_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
