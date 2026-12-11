"""SQLite database engine, session management, schema upgrades, and batch persistence."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, create_engine, event, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config.logging_config import get_logger
from app.core.exceptions import DatabaseError
from app.database.models.base import Base
from app.database.models.dataset import DatasetImport, DatasetMetadata
from app.database.models.metadata import AppMetadata, SystemEventRecord
from app.database.models.telemetry import (
    FlowFeature,
    NetworkCapture,
    NetworkFlow,
    ProcessingJob,
    TelemetryEvent,
)
from app.datasets.catalog import SUPPORTED_DATASETS

logger = get_logger("database")


class DatabaseManager:
    """Manages local SQLite lifecycle, schema upgrades, and batch telemetry persistence."""

    SCHEMA_VERSION = "2.0.0-phase2"
    BATCH_SIZE = 500

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path.resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._engine: Engine = create_engine(
            f"sqlite:///{self.database_path.as_posix()}",
            echo=False,
            future=True,
            connect_args={"check_same_thread": False},
        )
        self._configure_sqlite_pragmas()
        self._session_factory = sessionmaker(
            bind=self._engine,
            autoflush=False,
            autocommit=False,
            expire_on_commit=False,
        )

    def _configure_sqlite_pragmas(self) -> None:
        @event.listens_for(self._engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.close()

    @property
    def engine(self) -> Engine:
        """Expose the underlying SQLAlchemy engine."""
        return self._engine

    @contextmanager
    def session_scope(self) -> Iterator[Session]:
        """Provide a transactional SQLAlchemy session scope."""
        session = self._session_factory()
        try:
            yield session
            session.commit()
        except SQLAlchemyError as exc:
            session.rollback()
            raise DatabaseError(f"Database transaction failed: {exc}") from exc
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def initialize(
        self,
        workspace_name: str,
        app_version: str,
        *,
        active_phase: str = "Phase 2 — Telemetry & Datasets",
    ) -> None:
        """Create/upgrade tables, seed catalog metadata, and update runtime metadata."""
        try:
            Base.metadata.create_all(self._engine)
            self._run_schema_upgrades()
            with self.session_scope() as session:
                self._upsert_metadata(session, "schema_version", self.SCHEMA_VERSION, "system")
                self._upsert_metadata(session, "app_version", app_version, "system")
                self._upsert_metadata(session, "active_workspace", workspace_name, "workspace")
                self._upsert_metadata(session, "active_phase", active_phase, "lifecycle")
                self._upsert_metadata(
                    session,
                    "last_initialized_utc",
                    datetime.now(UTC).isoformat(timespec="seconds"),
                    "system",
                )
                self._seed_dataset_catalog(session)
            logger.info(
                "SQLite database initialized (schema %s) at %s",
                self.SCHEMA_VERSION,
                self.database_path,
            )
        except SQLAlchemyError as exc:
            logger.exception("Failed to initialize SQLite database")
            raise DatabaseError(f"Failed to initialize SQLite database: {exc}") from exc

    def _run_schema_upgrades(self) -> None:
        """Safely upgrade existing Phase 1 SQLite tables without dropping user data."""
        with self._engine.begin() as conn:
            # Ensure future columns on system_events / app_metadata exist if an older DB is opened.
            columns = {
                row[1]
                for row in conn.execute(text("PRAGMA table_info(system_events)")).fetchall()
            }
            if "is_demo" not in columns:
                conn.execute(
                    text("ALTER TABLE system_events ADD COLUMN is_demo BOOLEAN NOT NULL DEFAULT 0")
                )

    def _seed_dataset_catalog(self, session: Session) -> None:
        for spec in SUPPORTED_DATASETS:
            existing = session.scalar(
                select(DatasetMetadata).where(DatasetMetadata.dataset_key == spec.dataset_key)
            )
            schema_json = json.dumps(list(spec.expected_columns_hint))
            if existing is None:
                session.add(
                    DatasetMetadata(
                        dataset_key=spec.dataset_key,
                        dataset_name=spec.dataset_name,
                        source_url=spec.source_url,
                        license_terms=spec.license_terms,
                        download_status="instructions_available",
                        version_or_release=spec.version_or_release,
                        official_instructions=spec.official_instructions,
                        label_column=spec.label_column,
                        original_schema_json=schema_json,
                    )
                )
            else:
                existing.dataset_name = spec.dataset_name
                existing.source_url = spec.source_url
                existing.license_terms = spec.license_terms
                existing.version_or_release = spec.version_or_release
                existing.official_instructions = spec.official_instructions
                existing.label_column = spec.label_column
                existing.original_schema_json = schema_json

    def _upsert_metadata(self, session: Session, key: str, value: str, category: str) -> None:
        existing = session.scalar(select(AppMetadata).where(AppMetadata.key == key))
        if existing is None:
            session.add(AppMetadata(key=key, value=value, category=category))
        else:
            existing.value = value
            existing.category = category

    def get_metadata_map(self) -> dict[str, str]:
        """Return all stored application metadata keys and values."""
        with self.session_scope() as session:
            rows = session.scalars(select(AppMetadata).order_by(AppMetadata.key)).all()
            return {row.key: row.value for row in rows}

    def record_system_event(
        self,
        *,
        level: str,
        source: str,
        title: str,
        detail: str,
        is_demo: bool = False,
    ) -> None:
        """Persist a structured local application lifecycle event."""
        with self.session_scope() as session:
            session.add(
                SystemEventRecord(
                    level=level.upper(),
                    source=source,
                    title=title,
                    detail=detail,
                    is_demo=is_demo,
                )
            )

    def fetch_recent_events(self, limit: int = 12) -> list[SystemEventRecord]:
        """Fetch most recent recorded application events."""
        with self.session_scope() as session:
            stmt = select(SystemEventRecord).order_by(SystemEventRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    # ------------------------------------------------------------------
    # Processing Job Lifecycle
    # ------------------------------------------------------------------

    def create_processing_job(
        self,
        *,
        job_type: str,
        target_name: str,
        source_path: str,
        items_total: int | None = None,
    ) -> ProcessingJob:
        """Create and persist a new background processing job record."""
        with self.session_scope() as session:
            job = ProcessingJob(
                job_type=job_type,
                target_name=target_name,
                source_path=source_path,
                status="running",
                progress_pct=0,
                items_processed=0,
                items_total=items_total,
            )
            session.add(job)
            session.flush()
            session.refresh(job)
            return job

    def update_processing_job(
        self,
        job_id: int,
        *,
        status: str | None = None,
        progress_pct: int | None = None,
        items_processed: int | None = None,
        items_total: int | None = None,
        error_message: str | None = None,
        completed: bool = False,
    ) -> None:
        """Update job progress, final state, or error details."""
        with self.session_scope() as session:
            job = session.get(ProcessingJob, job_id)
            if job is None:
                return
            if status is not None:
                job.status = status
            if progress_pct is not None:
                job.progress_pct = max(0, min(100, progress_pct))
            if items_processed is not None:
                job.items_processed = items_processed
            if items_total is not None:
                job.items_total = items_total
            if error_message is not None:
                job.error_message = error_message
            if completed:
                job.completed_at = datetime.now(UTC)

    def list_processing_jobs(self, limit: int = 25) -> list[ProcessingJob]:
        """Return recent background processing jobs."""
        with self.session_scope() as session:
            stmt = select(ProcessingJob).order_by(ProcessingJob.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def count_active_jobs(self) -> int:
        """Return count of currently queued or running jobs."""
        with self.session_scope() as session:
            stmt = select(func.count(ProcessingJob.id)).where(
                ProcessingJob.status.in_(("queued", "running"))
            )
            return int(session.scalar(stmt) or 0)

    # ------------------------------------------------------------------
    # Network Capture, Flow & Telemetry Batch Persistence
    # ------------------------------------------------------------------

    def save_capture_results(
        self,
        *,
        job_id: int | None,
        file_name: str,
        file_path: str,
        file_format: str,
        file_size_bytes: int,
        sha256_hash: str,
        source_provenance: str,
        packets_total: int,
        packets_valid: int,
        packets_malformed: int,
        total_bytes: int,
        flows: list[dict[str, Any]],
        feature_envelopes: list[dict[str, Any]],
        telemetry_buckets: list[dict[str, Any]],
    ) -> NetworkCapture:
        """Persist capture summary, aggregated flows, standardized features, and time buckets."""
        with self.session_scope() as session:
            capture = NetworkCapture(
                job_id=job_id,
                file_name=file_name,
                file_path=file_path,
                file_format=file_format,
                file_size_bytes=file_size_bytes,
                sha256_hash=sha256_hash,
                source_provenance=source_provenance,
                status="completed",
                packets_total=packets_total,
                packets_valid=packets_valid,
                packets_malformed=packets_malformed,
                flows_extracted=len(flows),
                total_bytes=total_bytes,
                completed_at=datetime.now(UTC),
            )
            session.add(capture)
            session.flush()

            flow_models: list[NetworkFlow] = []
            for flow in flows:
                flow_models.append(
                    NetworkFlow(
                        capture_id=capture.id,
                        src_ip=flow["src_ip"],
                        dst_ip=flow["dst_ip"],
                        src_port=flow.get("src_port"),
                        dst_port=flow.get("dst_port"),
                        protocol=flow["protocol"],
                        first_seen=flow["first_seen"],
                        last_seen=flow["last_seen"],
                        duration_sec=flow["duration_sec"],
                        fwd_packets=flow["fwd_packets"],
                        bwd_packets=flow["bwd_packets"],
                        fwd_bytes=flow["fwd_bytes"],
                        bwd_bytes=flow["bwd_bytes"],
                        total_packets=flow["total_packets"],
                        total_bytes=flow["total_bytes"],
                        tcp_flags=flow.get("tcp_flags"),
                        pkt_size_min=flow.get("pkt_size_min"),
                        pkt_size_max=flow.get("pkt_size_max"),
                        pkt_size_mean=flow.get("pkt_size_mean"),
                        pkt_size_std=flow.get("pkt_size_std"),
                        iat_min=flow.get("iat_min"),
                        iat_max=flow.get("iat_max"),
                        iat_mean=flow.get("iat_mean"),
                        iat_std=flow.get("iat_std"),
                        source_provenance=source_provenance,
                    )
                )

            for idx in range(0, len(flow_models), self.BATCH_SIZE):
                session.add_all(flow_models[idx : idx + self.BATCH_SIZE])
            session.flush()

            feature_models: list[FlowFeature] = []
            for flow_model, env in zip(flow_models, feature_envelopes, strict=False):
                feature_models.append(
                    FlowFeature(
                        flow_id=flow_model.id,
                        schema_version=env["schema_version"],
                        source_type=env["source_type"],
                        raw_features_json=json.dumps(env["raw_features"], default=str),
                        normalized_features_json=json.dumps(env["normalized_features"]),
                        metadata_json=json.dumps(env["metadata"]),
                        ground_truth_label=env.get("ground_truth_label"),
                    )
                )
            for idx in range(0, len(feature_models), self.BATCH_SIZE):
                session.add_all(feature_models[idx : idx + self.BATCH_SIZE])

            bucket_models = [
                TelemetryEvent(
                    capture_id=capture.id,
                    bucket_epoch=b["bucket_epoch"],
                    bucket_width_sec=b["bucket_width_sec"],
                    packet_count=b["packet_count"],
                    byte_count=b["byte_count"],
                    flow_count=b["flow_count"],
                    tcp_count=b["tcp_count"],
                    udp_count=b["udp_count"],
                    other_count=b["other_count"],
                    source_provenance=source_provenance,
                )
                for b in telemetry_buckets
            ]
            for idx in range(0, len(bucket_models), self.BATCH_SIZE):
                session.add_all(bucket_models[idx : idx + self.BATCH_SIZE])

            session.refresh(capture)
            return capture

    def get_network_overview(self) -> dict[str, Any]:
        """Compute real aggregate telemetry metrics from persisted captures and flows."""
        with self.session_scope() as session:
            cap_row = session.execute(
                select(
                    func.count(NetworkCapture.id),
                    func.coalesce(func.sum(NetworkCapture.packets_total), 0),
                    func.coalesce(func.sum(NetworkCapture.total_bytes), 0),
                    func.coalesce(func.sum(NetworkCapture.flows_extracted), 0),
                )
            ).one()

            tcp_count = int(
                session.scalar(
                    select(func.count(NetworkFlow.id)).where(NetworkFlow.protocol == "TCP")
                )
                or 0
            )
            udp_count = int(
                session.scalar(
                    select(func.count(NetworkFlow.id)).where(NetworkFlow.protocol == "UDP")
                )
                or 0
            )
            other_count = int(
                session.scalar(
                    select(func.count(NetworkFlow.id)).where(
                        NetworkFlow.protocol.notin_(("TCP", "UDP"))
                    )
                )
                or 0
            )
            active_jobs = int(
                session.scalar(
                    select(func.count(ProcessingJob.id)).where(
                        ProcessingJob.status.in_(("queued", "running"))
                    )
                )
                or 0
            )
            latest_provenance = session.scalar(
                select(NetworkCapture.source_provenance)
                .order_by(NetworkCapture.id.desc())
                .limit(1)
            )
            return {
                "capture_count": int(cap_row[0] or 0),
                "total_packets": int(cap_row[1] or 0),
                "total_bytes": int(cap_row[2] or 0),
                "total_flows": int(cap_row[3] or 0),
                "tcp_flows": tcp_count,
                "udp_flows": udp_count,
                "other_flows": other_count,
                "active_jobs": active_jobs,
                "latest_provenance": latest_provenance,
            }

    def list_captures(self, limit: int = 25) -> list[NetworkCapture]:
        """Return recent imported network captures."""
        with self.session_scope() as session:
            stmt = select(NetworkCapture).order_by(NetworkCapture.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def query_flows(
        self,
        *,
        search_text: str = "",
        protocol: str = "ALL",
        limit: int = 500,
    ) -> list[NetworkFlow]:
        """Search and filter persisted bidirectional network flows."""
        with self.session_scope() as session:
            stmt = select(NetworkFlow)
            if protocol and protocol != "ALL":
                stmt = stmt.where(NetworkFlow.protocol == protocol)
            if search_text.strip():
                needle = f"%{search_text.strip()}%"
                stmt = stmt.where(
                    NetworkFlow.src_ip.ilike(needle)
                    | NetworkFlow.dst_ip.ilike(needle)
                    | NetworkFlow.protocol.ilike(needle)
                )
            stmt = stmt.order_by(NetworkFlow.first_seen.desc(), NetworkFlow.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_flow_with_feature(self, flow_id: int) -> tuple[NetworkFlow | None, FlowFeature | None]:
        """Fetch an individual flow record and its standardized feature envelope."""
        with self.session_scope() as session:
            flow = session.get(NetworkFlow, flow_id)
            if flow is None:
                return None, None
            feature = session.scalar(
                select(FlowFeature).where(FlowFeature.flow_id == flow_id).limit(1)
            )
            return flow, feature

    def get_telemetry_buckets(self, capture_id: int | None = None) -> list[TelemetryEvent]:
        """Return ordered time-series telemetry buckets for PyQtGraph charts."""
        with self.session_scope() as session:
            stmt = select(TelemetryEvent)
            if capture_id is not None:
                stmt = stmt.where(TelemetryEvent.capture_id == capture_id)
            stmt = stmt.order_by(TelemetryEvent.bucket_epoch.asc())
            return list(session.scalars(stmt).all())

    def get_top_endpoints(self, limit: int = 6) -> dict[str, list[tuple[str, int]]]:
        """Aggregate top source and destination IPs by total bytes."""
        with self.session_scope() as session:
            src_rows = session.execute(
                select(NetworkFlow.src_ip, func.sum(NetworkFlow.total_bytes).label("bytes"))
                .group_by(NetworkFlow.src_ip)
                .order_by(text("bytes DESC"))
                .limit(limit)
            ).all()
            dst_rows = session.execute(
                select(NetworkFlow.dst_ip, func.sum(NetworkFlow.total_bytes).label("bytes"))
                .group_by(NetworkFlow.dst_ip)
                .order_by(text("bytes DESC"))
                .limit(limit)
            ).all()
            return {
                "sources": [(str(ip), int(total or 0)) for ip, total in src_rows],
                "destinations": [(str(ip), int(total or 0)) for ip, total in dst_rows],
            }

    # ------------------------------------------------------------------
    # Dataset Catalog & Import Persistence
    # ------------------------------------------------------------------

    def list_dataset_metadata(self) -> list[DatasetMetadata]:
        """Return all catalogued cybersecurity dataset metadata rows."""
        with self.session_scope() as session:
            stmt = select(DatasetMetadata).order_by(DatasetMetadata.id.asc())
            return list(session.scalars(stmt).all())

    def save_dataset_import(
        self,
        *,
        dataset_key: str,
        job_id: int | None,
        file_name: str,
        raw_file_path: str,
        processed_file_path: str | None,
        file_sha256: str,
        processing_status: str,
        total_rows: int,
        total_columns: int,
        missing_values_count: int,
        duplicate_rows_count: int,
        label_column: str | None,
        imbalance_ratio: float | None,
        original_schema: list[str],
        inspection_summary: dict[str, Any],
        normalization_log: list[dict[str, Any]],
        feature_envelopes: list[dict[str, Any]] | None = None,
        error_message: str | None = None,
    ) -> DatasetImport:
        """Persist a dataset import record and update catalog download status."""
        with self.session_scope() as session:
            meta = session.scalar(
                select(DatasetMetadata).where(DatasetMetadata.dataset_key == dataset_key)
            )
            if meta is None:
                meta = DatasetMetadata(
                    dataset_key=dataset_key,
                    dataset_name=f"Custom CSV Dataset ({dataset_key})",
                    source_url="local://user-imported-csv",
                    license_terms="User-supplied local dataset",
                    download_status="imported_local",
                    version_or_release="local-v1",
                    official_instructions="Imported directly from local CSV file.",
                    label_column=label_column or "Label",
                    original_schema_json=json.dumps(original_schema),
                )
                session.add(meta)
                session.flush()
            else:
                meta.download_status = "imported_local"
                if original_schema:
                    meta.original_schema_json = json.dumps(original_schema)
                if label_column:
                    meta.label_column = label_column

            record = DatasetImport(
                dataset_metadata_id=meta.id,
                job_id=job_id,
                dataset_key=dataset_key,
                file_name=file_name,
                raw_file_path=raw_file_path,
                processed_file_path=processed_file_path,
                file_sha256=file_sha256,
                processing_status=processing_status,
                total_rows=total_rows,
                total_columns=total_columns,
                missing_values_count=missing_values_count,
                duplicate_rows_count=duplicate_rows_count,
                label_column=label_column,
                imbalance_ratio=imbalance_ratio,
                original_schema_json=json.dumps(original_schema),
                inspection_summary_json=json.dumps(inspection_summary, default=str),
                normalization_log_json=json.dumps(normalization_log, default=str),
                error_message=error_message,
            )
            session.add(record)
            session.flush()

            if feature_envelopes:
                feature_models = [
                    FlowFeature(
                        dataset_import_id=record.id,
                        schema_version=env["schema_version"],
                        source_type=env["source_type"],
                        raw_features_json=json.dumps(env["raw_features"], default=str),
                        normalized_features_json=json.dumps(env["normalized_features"]),
                        metadata_json=json.dumps(env["metadata"]),
                        ground_truth_label=env.get("ground_truth_label"),
                    )
                    for env in feature_envelopes
                ]
                for idx in range(0, len(feature_models), self.BATCH_SIZE):
                    session.add_all(feature_models[idx : idx + self.BATCH_SIZE])

            session.refresh(record)
            return record

    def list_dataset_imports(self, limit: int = 25) -> list[DatasetImport]:
        """Return recent CSV dataset imports."""
        with self.session_scope() as session:
            stmt = select(DatasetImport).order_by(DatasetImport.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def health_check(self) -> bool:
        """Verify local SQLite connectivity."""
        try:
            with self._engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except SQLAlchemyError as exc:
            logger.error("SQLite health check failed: %s", exc)
            return False

    def dispose(self) -> None:
        """Release all pooled database connections."""
        self._engine.dispose()
