"""ORM models for cybersecurity dataset catalog metadata and CSV import records."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.models.base import Base


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_uid() -> str:
    return uuid4().hex


class DatasetMetadata(Base):
    """Catalog metadata for supported public and custom cybersecurity datasets."""

    __tablename__ = "dataset_metadata"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    dataset_key: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_url: Mapped[str] = mapped_column(Text, nullable=False)
    license_terms: Mapped[str] = mapped_column(Text, nullable=False)
    download_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="not_downloaded"
    )
    version_or_release: Mapped[str] = mapped_column(String(64), nullable=False)
    official_instructions: Mapped[str] = mapped_column(Text, nullable=False)
    label_column: Mapped[str] = mapped_column(String(64), nullable=False, default="Label")
    original_schema_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )

    imports: Mapped[list[DatasetImport]] = relationship(
        back_populates="dataset_metadata", cascade="all, delete-orphan"
    )


class DatasetImport(Base):
    """Tracks individual CSV dataset imports, inspection profiles, and normalization runs."""

    __tablename__ = "dataset_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    import_uid: Mapped[str] = mapped_column(
        String(36), unique=True, nullable=False, default=_new_uid, index=True
    )
    dataset_metadata_id: Mapped[int | None] = mapped_column(
        ForeignKey("dataset_metadata.id", ondelete="SET NULL"), nullable=True, index=True
    )
    job_id: Mapped[int | None] = mapped_column(
        ForeignKey("processing_jobs.id", ondelete="SET NULL"), nullable=True, index=True
    )
    dataset_key: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    raw_file_path: Mapped[str] = mapped_column(Text, nullable=False)
    processed_file_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    file_sha256: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    import_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utc_now, index=True
    )
    processing_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="processing", index=True
    )
    total_rows: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_columns: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    missing_values_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate_rows_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    label_column: Mapped[str | None] = mapped_column(String(64), nullable=True)
    imbalance_ratio: Mapped[float | None] = mapped_column(Float, nullable=True)
    original_schema_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    inspection_summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    normalization_log_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)

    dataset_metadata: Mapped[DatasetMetadata | None] = relationship(back_populates="imports")
