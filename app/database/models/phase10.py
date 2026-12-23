"""Phase 10 ORM models for live monitoring, detection rules, risk, assets, cases, and curation."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.models.base import Base


class LiveCaptureSessionRecord(Base):
    """Persisted metadata for an explicit-consent live monitor or controlled replay session."""

    __tablename__ = "live_capture_sessions"
    __table_args__ = (
        Index("ix_live_capture_sessions_status", "status"),
        Index("ix_live_capture_sessions_started", "started_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_uid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    interface_name: Mapped[str] = mapped_column(String(128), nullable=False)
    capture_filter: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    mode: Mapped[str] = mapped_column(String(32), default="pcap_replay", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="stopped", nullable=False)
    operator_authorized: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    queue_maxsize: Mapped[int] = mapped_column(Integer, default=2048, nullable=False)
    packets_received: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    packets_dropped: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    flows_emitted: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    stopped_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class DetectionRuleRecord(Base):
    """Deterministic defensive detection rule definition with versioning and provenance."""

    __tablename__ = "detection_rules"
    __table_args__ = (
        Index("ix_detection_rules_enabled", "enabled"),
        Index("ix_detection_rules_category", "category"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="Medium", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    conditions_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    window_sec: Mapped[int] = mapped_column(Integer, default=300, nullable=False)
    threshold_val: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    required_evidence_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    provenance: Mapped[str] = mapped_column(String(64), default="aegis.builtin.v1", nullable=False)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class RuleMatchRecord(Base):
    """Individual rule hit emitted with rule metadata, non-causal caveat, and evidence refs."""

    __tablename__ = "rule_matches"
    __table_args__ = (
        Index("ix_rule_matches_rule_uid", "rule_uid"),
        Index("ix_rule_matches_matched_at", "matched_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    match_uid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    rule_id: Mapped[int | None] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True
    )
    rule_uid: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_flows.id", ondelete="SET NULL"), nullable=True
    )
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dst_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str] = mapped_column(String(32), default="Medium", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    uncertainty_note: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    matched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class AssetEntityRecord(Base):
    """Deduplicated observed network endpoint, service, domain, or supplied host entity."""

    __tablename__ = "asset_entities"
    __table_args__ = (
        Index("ix_asset_entities_type", "entity_type"),
        Index("ix_asset_entities_last_seen", "last_seen_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    entity_key: Mapped[str] = mapped_column(String(192), unique=True, nullable=False)
    entity_type: Mapped[str] = mapped_column(String(32), nullable=False)
    display_name: Mapped[str] = mapped_column(String(192), nullable=False)
    ownership_note: Mapped[str] = mapped_column(String(256), default="Unknown", nullable=False)
    is_private_ip: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_unknown_asset: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    protocols_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    services_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    provenance: Mapped[str] = mapped_column(String(64), default="flow_observation", nullable=False)
    analyst_corrected: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    observation_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class EntityRelationRecord(Base):
    """Directed relationship connecting observed entities, investigations, and incidents."""

    __tablename__ = "entity_relations"
    __table_args__ = (
        Index("ix_entity_relations_src", "src_entity_id"),
        Index("ix_entity_relations_dst", "dst_entity_id"),
        Index("ix_entity_relations_incident", "incident_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    src_entity_id: Mapped[int] = mapped_column(
        ForeignKey("asset_entities.id", ondelete="CASCADE"), nullable=False
    )
    dst_entity_id: Mapped[int | None] = mapped_column(
        ForeignKey("asset_entities.id", ondelete="CASCADE"), nullable=True
    )
    relation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(128), nullable=False)
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True
    )
    incident_id: Mapped[int | None] = mapped_column(
        ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    evidence_uid: Mapped[str | None] = mapped_column(String(36), nullable=True)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class IncidentRiskAssessmentRecord(Base):
    """Explainable 0-100 risk score breakdown separated cleanly from severity & confirmation."""

    __tablename__ = "incident_risk_assessments"
    __table_args__ = (
        Index("ix_risk_target", "target_type", "target_id"),
        Index("ix_risk_assessed_at", "assessed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    assessment_uid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[int] = mapped_column(Integer, nullable=False)
    scoring_version: Mapped[str] = mapped_column(
        String(32), default="aegis.risk.v1", nullable=False
    )
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    ml_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    correlation_confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    confirmation_state: Mapped[str] = mapped_column(String(32), nullable=False)
    weights_json: Mapped[str] = mapped_column(Text, default="{}", nullable=False)
    contributing_factors_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    uncertainty_notes_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    assessed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class CaseChecklistItemRecord(Base):
    """Analyst workflow checklist step attached to an incident or investigation."""

    __tablename__ = "case_checklist_items"
    __table_args__ = (Index("ix_checklist_target", "target_type", "target_id", "step_order"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[int] = mapped_column(Integer, nullable=False)
    step_order: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    title: Mapped[str] = mapped_column(String(192), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending", nullable=False)
    assigned_analyst: Mapped[str] = mapped_column(String(64), default="Unassigned", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class CaseMilestoneRecord(Base):
    """Timeline annotation, milestone, or handoff marker recorded during case work."""

    __tablename__ = "case_milestones"
    __table_args__ = (Index("ix_case_milestones_target", "target_type", "target_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[int] = mapped_column(Integer, nullable=False)
    milestone_type: Mapped[str] = mapped_column(String(48), default="annotation", nullable=False)
    title: Mapped[str] = mapped_column(String(192), nullable=False)
    detail: Mapped[str] = mapped_column(Text, default="", nullable=False)
    actor: Mapped[str] = mapped_column(String(64), default="Local Analyst", nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )


class CuratedTrainingSampleRecord(Base):
    """Controlled feedback candidate sample queued for explicit analyst training review."""

    __tablename__ = "curated_training_samples"
    __table_args__ = (
        Index("ix_curation_status", "review_status"),
        Index("ix_curation_prediction", "prediction_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    sample_uid: Mapped[str] = mapped_column(String(36), unique=True, nullable=False)
    prediction_id: Mapped[int] = mapped_column(
        ForeignKey("flow_predictions.id", ondelete="CASCADE"), nullable=False
    )
    flow_id: Mapped[int] = mapped_column(
        ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=False
    )
    proposed_label: Mapped[str] = mapped_column(String(64), nullable=False)
    analyst_verdict: Mapped[str] = mapped_column(String(32), nullable=False)
    review_status: Mapped[str] = mapped_column(String(32), default="pending_review", nullable=False)
    reviewer: Mapped[str] = mapped_column(String(64), default="Local Analyst", nullable=False)
    notes: Mapped[str] = mapped_column(Text, default="", nullable=False)
    export_batch_uid: Mapped[str | None] = mapped_column(String(36), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(UTC), nullable=False
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
