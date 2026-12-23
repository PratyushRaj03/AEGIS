"""Phase 9 SQLAlchemy ORM models for advanced ML evaluation, TI feeds, feedback, and correlation."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_uid(prefix: str) -> str:
    return f"{prefix}_{uuid4().hex[:12]}"


class ModelEvaluationReportRecord(Base):
    """Stores Phase 9.1 comprehensive ML evaluation, calibration, FP/FN, and drift reports."""

    __tablename__ = "ml_evaluation_reports"
    __table_args__ = (
        Index("ix_ml_eval_model_created", "model_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evaluation_uid: Mapped[str] = mapped_column(
        String(40), unique=True, nullable=False, default=lambda: _new_uid("eval"), index=True
    )
    model_id: Mapped[int] = mapped_column(
        ForeignKey("trained_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    dataset_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="SET NULL"), nullable=True
    )
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(160), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    decision_threshold: Mapped[float | None] = mapped_column(Float, nullable=True)
    calibrated_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    calibration_method: Mapped[str] = mapped_column(String(32), nullable=False, default="none")

    accuracy: Mapped[float | None] = mapped_column(Float, nullable=True)
    precision_weighted: Mapped[float | None] = mapped_column(Float, nullable=True)
    recall_weighted: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_weighted: Mapped[float | None] = mapped_column(Float, nullable=True)
    f1_macro: Mapped[float | None] = mapped_column(Float, nullable=True)
    roc_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    pr_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    brier_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    ece_score: Mapped[float | None] = mapped_column(Float, nullable=True)

    drift_psi: Mapped[float | None] = mapped_column(Float, nullable=True)
    drift_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unavailable")
    imbalance_ratio: Mapped[float | None] = mapped_column(Float, nullable=True)
    leakage_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    metrics_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    fp_fn_analysis_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    drift_details_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class DetectionFeedbackRecord(Base):
    """Stores analyst feedback on ML flow detections for false-positive/negative review."""

    __tablename__ = "detection_feedback"
    __table_args__ = (
        Index("ix_feedback_pred_created", "prediction_id", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prediction_id: Mapped[int] = mapped_column(
        ForeignKey("flow_predictions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    flow_id: Mapped[int] = mapped_column(
        ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False, index=True
    )
    model_id: Mapped[int] = mapped_column(
        ForeignKey("trained_models.id", ondelete="CASCADE"), nullable=False, index=True
    )
    verdict: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    analyst_name: Mapped[str] = mapped_column(String(64), nullable=False, default="Local Analyst")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )


class ThreatIntelFeedRecord(Base):
    """Tracks public and local Threat Intelligence feeds, licenses, TTLs, and sync health."""

    __tablename__ = "threat_intel_feeds"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    feed_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    feed_name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    license_terms: Mapped[str] = mapped_column(String(128), nullable=False, default="Public")
    ioc_types_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    opt_in_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    cache_ttl_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=86_400)
    last_status: Mapped[str] = mapped_column(String(32), nullable=False, default="offline_ready")
    last_fetch_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    ioc_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    feed_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")


class ThreatIntelIOCRecord(Base):
    """Normalized, deduplicated Threat Intelligence IOC cache with provenance and expiry."""

    __tablename__ = "threat_intel_iocs"
    __table_args__ = (
        UniqueConstraint("ioc_type", "canonical_value", name="uq_ti_ioc_type_value"),
        Index("ix_ti_ioc_lookup", "canonical_value", "is_active"),
        Index("ix_ti_ioc_source", "source_feed", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    canonical_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium", index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.75)
    source_feed: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    sources_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    provenance_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tags_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)


class CorrelationRunRecord(Base):
    """Persists cross-source event correlation runs and unified security timelines."""

    __tablename__ = "correlation_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_uid: Mapped[str] = mapped_column(
        String(40), unique=True, nullable=False, default=lambda: _new_uid("corr"), index=True
    )
    title: Mapped[str] = mapped_column(String(160), nullable=False)
    window_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    rules_applied_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    events_scanned: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    clusters_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    timeline_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    clusters_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    timeline_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    links: Mapped[list[CorrelationLinkRecord]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )


class CorrelationLinkRecord(Base):
    """Individual correlated cluster / evidence linkage with causal disclaimer."""

    __tablename__ = "correlation_links"
    __table_args__ = (
        Index("ix_corr_links_indicator", "primary_indicator", "severity"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_run_id: Mapped[int] = mapped_column(
        ForeignKey("correlation_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    cluster_uid: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="medium")
    primary_indicator: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    source_types_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    evidence_refs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    explanation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    causal_disclaimer: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    run: Mapped[CorrelationRunRecord] = relationship(back_populates="links")
