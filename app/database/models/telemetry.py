"""ORM models for background processing jobs, captures, flows, features, and telemetry."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_uid() -> str:
    return uuid4().hex


class ProcessingJob(Base):
    """Tracks asynchronous background ingestion and dataset processing jobs."""

    __tablename__ = "processing_jobs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    job_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    job_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    target_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_path: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="queued", index=True
    )
    progress_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    items_processed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    items_total: Mapped[int | None] = mapped_column(Integer, nullable=True)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    captures: Mapped[list[NetworkCapture]] = relationship(
        back_populates="job", cascade="all, delete-orphan"
    )


class NetworkCapture(Base):
    """Stores metadata for an imported PCAP/PCAPNG file or authorized capture session."""

    __tablename__ = "network_captures"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    capture_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("processing_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[str] = mapped_column(Text, nullable=False)
    file_format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_provenance: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pcap_import", index=True
    )
    status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="processing", index=True
    )
    packets_total: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_valid: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    packets_malformed: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flows_extracted: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    job: Mapped[ProcessingJob | None] = relationship(back_populates="captures")
    flows: Mapped[list[NetworkFlow]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )
    telemetry_events: Mapped[list[TelemetryEvent]] = relationship(
        back_populates="capture", cascade="all, delete-orphan"
    )


class NetworkFlow(Base):
    """Stores bidirectional aggregated network flow metadata (no packet payloads)."""

    __tablename__ = "network_flows"
    __table_args__ = (
        Index("ix_network_flows_capture_proto", "capture_id", "protocol"),
        Index("ix_network_flows_endpoints", "src_ip", "dst_ip"),
        Index("ix_network_flows_first_seen", "first_seen"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    flow_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    capture_id: Mapped[int] = mapped_column(
        ForeignKey("network_captures.id", ondelete="CASCADE"), nullable=False, index=True
    )
    src_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    dst_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    src_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    dst_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False, index=True)

    first_seen: Mapped[float] = mapped_column(Float, nullable=False)
    last_seen: Mapped[float] = mapped_column(Float, nullable=False)
    duration_sec: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)

    fwd_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bwd_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    fwd_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    bwd_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_packets: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    tcp_flags: Mapped[str | None] = mapped_column(String(128), nullable=True)

    pkt_size_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    pkt_size_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    pkt_size_mean: Mapped[float | None] = mapped_column(Float, nullable=True)
    pkt_size_std: Mapped[float | None] = mapped_column(Float, nullable=True)

    iat_min: Mapped[float | None] = mapped_column(Float, nullable=True)
    iat_max: Mapped[float | None] = mapped_column(Float, nullable=True)
    iat_mean: Mapped[float | None] = mapped_column(Float, nullable=True)
    iat_std: Mapped[float | None] = mapped_column(Float, nullable=True)

    source_provenance: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pcap_import"
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    capture: Mapped[NetworkCapture] = relationship(back_populates="flows")
    feature_records: Mapped[list[FlowFeature]] = relationship(
        back_populates="flow", cascade="all, delete-orphan"
    )


class FlowFeature(Base):
    """Stores standardized internal flow features strictly separated from ground-truth labels."""

    __tablename__ = "flow_features"
    __table_args__ = (
        Index("ix_flow_features_source_schema", "source_type", "schema_version"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    feature_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    flow_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_flows.id", ondelete="CASCADE"), nullable=True, index=True
    )
    dataset_import_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_imports.id", ondelete="CASCADE"), nullable=True, index=True
    )
    schema_version: Mapped[str] = mapped_column(String(32), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    raw_features_json: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_features_json: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[str] = mapped_column(Text, nullable=False)
    ground_truth_label: Mapped[str | None] = mapped_column(
        String(128), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now
    )

    flow: Mapped[NetworkFlow | None] = relationship(back_populates="feature_records")


class TelemetryEvent(Base):
    """Stores time-bucketed traffic metrics for fast PyQtGraph visualization."""

    __tablename__ = "telemetry_events"
    __table_args__ = (
        Index("ix_telemetry_events_capture_bucket", "capture_id", "bucket_epoch"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    capture_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_captures.id", ondelete="CASCADE"), nullable=True, index=True
    )
    bucket_epoch: Mapped[float] = mapped_column(Float, nullable=False, index=True)
    bucket_width_sec: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    packet_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    byte_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    flow_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tcp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    udp_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    other_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    source_provenance: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pcap_import"
    )

    capture: Mapped[NetworkCapture | None] = relationship(back_populates="telemetry_events")
