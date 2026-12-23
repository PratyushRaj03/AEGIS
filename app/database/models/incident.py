"""SQLAlchemy ORM models for Phase 7 Incident Management, Evidence & Reporting."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import (
    Boolean,
    DateTime,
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


def _new_incident_uid() -> str:
    return f"inc_{uuid4().hex[:12]}"


def _new_evidence_uid() -> str:
    return f"evid_{uuid4().hex[:12]}"


def _new_note_uid() -> str:
    return f"note_{uuid4().hex[:12]}"


def _new_report_uid() -> str:
    return f"rep_{uuid4().hex[:12]}"


class IncidentRecord(Base):
    """Security incident case record linked cleanly to investigations, evidence, and reports."""

    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_status_severity", "status", "severity"),
        Index("ix_incidents_updated", "updated_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_incident_uid, index=True
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    category: Mapped[str] = mapped_column(String(80), nullable=False, default="Unclassified")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="Medium", index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="New", index=True)
    confirmation_state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="Suspected", index=True
    )
    assigned_analyst: Mapped[str] = mapped_column(
        String(128), nullable=False, default="Unassigned"
    )
    primary_investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    linked_investigation_ids_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]"
    )

    first_detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    evidence_items: Mapped[list[IncidentEvidenceRecord]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    notes: Mapped[list[IncidentNoteRecord]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    history_entries: Mapped[list[IncidentHistoryRecord]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )
    reports: Mapped[list[IncidentReportRecord]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentEvidenceRecord(Base):
    """Centralized immutable provenance record linking evidence artifacts to incidents."""

    __tablename__ = "incident_evidence"
    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "source_agent_or_subsystem",
            "original_source_ref",
            "evidence_type",
            name="uq_incident_evidence_origin",
        ),
        Index("ix_incident_evidence_incident_tier", "incident_id", "epistemic_tier"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_evidence_uid, index=True
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    investigation_id: Mapped[int | None] = mapped_column(
        ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    epistemic_tier: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    source_agent_or_subsystem: Mapped[str] = mapped_column(String(64), nullable=False)
    original_source_ref: Mapped[str] = mapped_column(String(160), nullable=False)
    timestamp_utc: Mapped[str | None] = mapped_column(String(64), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    is_analyst_generated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    review_status: Mapped[str] = mapped_column(String(32), nullable=False, default="unreviewed")
    reviewer: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    incident: Mapped[IncidentRecord] = relationship(back_populates="evidence_items")


class IncidentNoteRecord(Base):
    """Analyst notes, conclusions, and triage actions recorded on an incident."""

    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    note_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_note_uid, index=True
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    note_type: Mapped[str] = mapped_column(String(32), nullable=False, default="analyst_note")
    author: Mapped[str] = mapped_column(String(128), nullable=False, default="Local Analyst")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    referenced_evidence_uids_json: Mapped[str] = mapped_column(
        Text, nullable=False, default="[]"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    incident: Mapped[IncidentRecord] = relationship(back_populates="notes")


class IncidentHistoryRecord(Base):
    """Immutable audit log of incident lifecycle state transitions and actions."""

    __tablename__ = "incident_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="Local Analyst")
    previous_value: Mapped[str | None] = mapped_column(String(200), nullable=True)
    new_value: Mapped[str | None] = mapped_column(String(200), nullable=True)
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )

    incident: Mapped[IncidentRecord] = relationship(back_populates="history_entries")


class IncidentReportRecord(Base):
    """Persisted metadata and integrity checksums for exported PDF and JSON reports."""

    __tablename__ = "incident_reports"
    __table_args__ = (
        Index("ix_incident_reports_incident_fmt", "incident_id", "report_format"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_report_uid, index=True
    )
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True
    )
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("processing_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    report_format: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="running", index=True)
    file_path: Mapped[str] = mapped_column(Text, nullable=False, default="")
    file_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    content_digest: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    incident: Mapped[IncidentRecord] = relationship(back_populates="reports")
