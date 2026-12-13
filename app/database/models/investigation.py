"""ORM models for Phase 5 LangGraph orchestrated cybersecurity investigations."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_investigation_uid() -> str:
    return f"inv_{uuid4().hex[:12]}"


class InvestigationRecord(Base):
    """Persists coordinated LangGraph multi-agent investigation lifecycle & evidence."""

    __tablename__ = "investigations"
    __table_args__ = (
        Index("ix_investigations_status_started", "status", "started_at"),
        Index("ix_investigations_type", "request_type"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    investigation_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_investigation_uid, index=True
    )
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("processing_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )

    title: Mapped[str] = mapped_column(String(200), nullable=False)
    request_type: Mapped[str] = mapped_column(
        String(64), nullable=False, default="full_investigation"
    )
    trigger_source: Mapped[str] = mapped_column(String(32), nullable=False, default="manual_ui")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", index=True)

    focus_indicator: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    request_payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    available_context_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    max_steps: Mapped[int] = mapped_column(Integer, nullable=False, default=12)
    steps_executed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    execution_sequence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    supervisor_decisions_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    agent_results_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    evidence_refs_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    correlated_findings_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    recommendations_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    missing_evidence_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    consolidated_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    recommendations_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # Phase 6: Integrated ML model, prediction summaries, & epistemic traceability
    model_id: Mapped[int | None] = mapped_column(
        ForeignKey("trained_models.id", ondelete="SET NULL"), nullable=True, index=True
    )
    model_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    model_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evaluated_flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    suspicious_flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    prediction_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    epistemic_sections_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    correlated_entities_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    confidence_assessment_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    llm_used: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    llm_model: Mapped[str | None] = mapped_column(String(64), nullable=True)
    warnings_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    duration_sec: Mapped[float | None] = mapped_column(Float, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utc_now)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
