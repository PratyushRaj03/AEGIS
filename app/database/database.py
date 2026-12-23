"""SQLite database engine, session management, schema upgrades, and batch persistence."""

from __future__ import annotations

import contextlib
import json
import os
import re
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from threading import Lock
from typing import Any

from sqlalchemy import Engine, case, create_engine, event, func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.core.exceptions import DatabaseError
from app.database.models import phase10 as _phase10_models  # noqa: F401
from app.database.models.agent import AgentRunRecord
from app.database.models.base import Base
from app.database.models.dataset import DatasetImport, DatasetMetadata
from app.database.models.incident import (
    IncidentEvidenceRecord,
    IncidentHistoryRecord,
    IncidentNoteRecord,
    IncidentRecord,
    IncidentReportRecord,
)
from app.database.models.investigation import InvestigationRecord
from app.database.models.metadata import AppMetadata, SystemEventRecord
from app.database.models.ml import (
    CrossDatasetEvaluation,
    FlowPrediction,
    GeneralizationReportRecord,
    MLExperiment,
    TrainedModel,
)
from app.database.models.phase9 import (
    CorrelationLinkRecord,
    CorrelationRunRecord,
    DetectionFeedbackRecord,
    ModelEvaluationReportRecord,
    ThreatIntelFeedRecord,
    ThreatIntelIOCRecord,
)
from app.database.models.telemetry import (
    FlowFeature,
    NetworkCapture,
    NetworkFlow,
    ProcessingJob,
    TelemetryEvent,
)
from app.datasets.catalog import SUPPORTED_DATASETS

logger = get_logger("database")
_DB_INIT_LOCKS_GUARD = Lock()
_DB_INIT_LOCKS: dict[Path, Lock] = {}


def _get_process_db_lock(database_path: Path) -> Lock:
    resolved = database_path.resolve()
    with _DB_INIT_LOCKS_GUARD:
        lock = _DB_INIT_LOCKS.get(resolved)
        if lock is None:
            lock = Lock()
            _DB_INIT_LOCKS[resolved] = lock
        return lock


class DatabaseManager:
    """Manages local SQLite lifecycle, schema upgrades, and batch telemetry/ML persistence."""

    SCHEMA_VERSION = "10.0.0-phase10"
    BATCH_SIZE = 1000

    def __init__(self, database_path: Path) -> None:
        self.database_path = database_path.resolve()
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_thread_lock = _get_process_db_lock(self.database_path)
        self._initialized = False
        self._engine: Engine = create_engine(
            f"sqlite:///{self.database_path.as_posix()}",
            echo=False,
            future=True,
            connect_args={"check_same_thread": False, "timeout": 15.0},
        )
        self._configure_sqlite_pragmas()
        with self._acquire_init_lock():
            self._enable_wal_mode()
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
            cursor.execute("PRAGMA busy_timeout=15000")
            cursor.close()

    def _enable_wal_mode(self) -> None:
        with self._engine.connect() as conn:
            conn.exec_driver_sql("PRAGMA journal_mode=WAL")

    @property
    def engine(self) -> Engine:
        """Expose the underlying SQLAlchemy engine."""
        return self._engine

    @property
    def is_initialized(self) -> bool:
        """Return True only when the last initialize() completed without error."""
        return self._initialized

    @contextmanager
    def _acquire_init_lock(self, timeout_sec: float = 15.0) -> Iterator[None]:
        """Serialize SQLite DDL initialization across threads and concurrent AEGIS processes."""
        lock_path = self.database_path.with_name(f"{self.database_path.name}.init.lock")
        with self._init_thread_lock:
            lock_fh = lock_path.open("a+b")
            locked = False
            try:
                lock_fh.seek(0, os.SEEK_END)
                if lock_fh.tell() == 0:
                    lock_fh.write(b"1")
                    lock_fh.flush()
                deadline = time.monotonic() + timeout_sec
                if os.name == "nt":
                    import msvcrt

                    while True:
                        try:
                            lock_fh.seek(0)
                            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_NBLCK, 1)
                            locked = True
                            break
                        except OSError as exc:
                            if time.monotonic() >= deadline:
                                raise DatabaseError(
                                    "Timed out waiting for SQLite initialization lock "
                                    f"({lock_path.name})."
                                ) from exc
                            time.sleep(0.05)
                else:
                    import fcntl

                    while True:
                        try:
                            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                            locked = True
                            break
                        except OSError as exc:
                            if time.monotonic() >= deadline:
                                raise DatabaseError(
                                    "Timed out waiting for SQLite initialization lock "
                                    f"({lock_path.name})."
                                ) from exc
                            time.sleep(0.05)
                yield
            finally:
                if locked:
                    with contextlib.suppress(Exception):
                        if os.name == "nt":
                            import msvcrt

                            lock_fh.seek(0)
                            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl

                            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)
                with contextlib.suppress(Exception):
                    lock_fh.close()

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
        active_phase: str = "Phase 10 — Autonomous SOC Intelligence",
    ) -> None:
        """Create/upgrade tables, seed catalog metadata, and update runtime metadata."""
        self._initialized = False
        try:
            with self._acquire_init_lock():
                prior_schema: str | None = None
                with self._engine.connect() as conn:
                    tables = {
                        row[0]
                        for row in conn.execute(
                            text("SELECT name FROM sqlite_master WHERE type='table'")
                        ).fetchall()
                    }
                    if "app_metadata" in tables:
                        row = conn.execute(
                            text("SELECT value FROM app_metadata WHERE key = 'schema_version'")
                        ).fetchone()
                        if row and isinstance(row[0], str):
                            prior_schema = row[0]
                            prior_major = str(row[0]).split(".", 1)[0]
                            curr_major = self.SCHEMA_VERSION.split(".", 1)[0]
                            if (
                                prior_major.isdigit()
                                and curr_major.isdigit()
                                and int(prior_major) > int(curr_major)
                            ):
                                raise DatabaseError(
                                    f"Refusing schema downgrade from existing '{row[0]}' "
                                    f"to '{self.SCHEMA_VERSION}'."
                                )
                if (
                    prior_schema is not None
                    and prior_schema != self.SCHEMA_VERSION
                    and self.database_path.exists()
                    and self.database_path.stat().st_size > 0
                ):
                    self._create_pre_upgrade_backup(prior_schema)
                Base.metadata.create_all(self._engine, checkfirst=True)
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
                self._initialized = True
                logger.info(
                    "SQLite database initialized (schema %s) at %s",
                    self.SCHEMA_VERSION,
                    self.database_path,
                )
        except DatabaseError:
            self._initialized = False
            logger.critical("SQLite database initialization aborted due to DatabaseError")
            raise
        except SQLAlchemyError as exc:
            self._initialized = False
            logger.exception("Failed to initialize SQLite database")
            raise DatabaseError(f"Failed to initialize SQLite database: {exc}") from exc

    @staticmethod
    def _ensure_table_columns(conn: Any, table_name: str, column_ddl: dict[str, str]) -> None:
        """Safely add missing columns on existing SQLite tables without dropping data."""
        ident_re = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
        if table_name not in Base.metadata.tables or not ident_re.match(table_name):
            raise DatabaseError(f"Invalid SQLite migration table identifier: {table_name}")
        existing = {
            row[1] for row in conn.execute(text(f"PRAGMA table_info({table_name})")).fetchall()
        }
        if not existing:
            return
        for col_name, col_type in column_ddl.items():
            if not ident_re.match(col_name):
                raise DatabaseError(f"Invalid SQLite migration column identifier: {col_name}")
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"))

    def _run_schema_upgrades(self) -> None:
        """Safely upgrade existing Phase 1-5 SQLite tables without dropping user data."""
        with self._engine.begin() as conn:
            self._ensure_table_columns(
                conn,
                "system_events",
                {"is_demo": "BOOLEAN NOT NULL DEFAULT 0"},
            )
            self._ensure_table_columns(
                conn,
                "flow_predictions",
                {
                    "experiment_id": "INTEGER REFERENCES ml_experiments(id) ON DELETE SET NULL",
                    "evaluation_uid": "VARCHAR(36)",
                },
            )
            self._ensure_table_columns(
                conn,
                "investigations",
                {
                    "model_id": "INTEGER REFERENCES trained_models(id) ON DELETE SET NULL",
                    "model_name": "VARCHAR(128)",
                    "model_version": "VARCHAR(32)",
                    "evaluated_flow_count": "INTEGER NOT NULL DEFAULT 0",
                    "suspicious_flow_count": "INTEGER NOT NULL DEFAULT 0",
                    "prediction_summary_json": "TEXT NOT NULL DEFAULT '{}'",
                    "epistemic_sections_json": "TEXT NOT NULL DEFAULT '{}'",
                    "correlated_entities_json": "TEXT NOT NULL DEFAULT '[]'",
                    "confidence_assessment_json": "TEXT NOT NULL DEFAULT '{}'",
                },
            )
            self._ensure_table_columns(
                conn,
                "trained_models",
                {
                    "promotion_stage": "VARCHAR(32) NOT NULL DEFAULT 'candidate'",
                    "is_calibrated": "BOOLEAN NOT NULL DEFAULT 0",
                    "calibration_method": "VARCHAR(32)",
                    "custom_threshold": "REAL",
                },
            )
            self._ensure_table_columns(
                conn,
                "incident_evidence",
                {
                    "review_status": "VARCHAR(32) NOT NULL DEFAULT 'unreviewed'",
                    "reviewer": "VARCHAR(64)",
                },
            )
            for idx_ddl in (
                "CREATE INDEX IF NOT EXISTS ix_network_flows_capture_first_seen "
                "ON network_flows (capture_id, first_seen DESC)",
                "CREATE INDEX IF NOT EXISTS ix_network_flows_protocol ON network_flows (protocol)",
                "CREATE INDEX IF NOT EXISTS ix_flow_predictions_model_flow "
                "ON flow_predictions (model_id, flow_id)",
                "CREATE INDEX IF NOT EXISTS ix_flow_predictions_predicted_class "
                "ON flow_predictions (predicted_class)",
                "CREATE INDEX IF NOT EXISTS ix_processing_jobs_status ON processing_jobs (status)",
                "CREATE INDEX IF NOT EXISTS ix_system_events_level ON system_events (level)",
            ):
                conn.execute(text(idx_ddl))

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
                    title=redact_sensitive_text(title),
                    detail=redact_sensitive_text(detail),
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
                target_name=redact_sensitive_text(target_name),
                source_path=redact_sensitive_text(source_path),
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
                job.error_message = redact_sensitive_text(error_message)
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

            proto_row = session.execute(
                select(
                    func.coalesce(func.sum(case((NetworkFlow.protocol == "TCP", 1), else_=0)), 0),
                    func.coalesce(func.sum(case((NetworkFlow.protocol == "UDP", 1), else_=0)), 0),
                    func.coalesce(
                        func.sum(case((NetworkFlow.protocol.notin_(("TCP", "UDP")), 1), else_=0)),
                        0,
                    ),
                )
            ).one()
            tcp_count = int(proto_row[0] or 0)
            udp_count = int(proto_row[1] or 0)
            other_count = int(proto_row[2] or 0)
            active_jobs = int(
                session.scalar(
                    select(func.count(ProcessingJob.id)).where(
                        ProcessingJob.status.in_(("queued", "running"))
                    )
                )
                or 0
            )
            latest_provenance = session.scalar(
                select(NetworkCapture.source_provenance).order_by(NetworkCapture.id.desc()).limit(1)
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

    def get_prediction_summary(self) -> dict[str, int]:
        """Compute aggregate ML prediction counts across persisted FlowPrediction rows."""
        with self.session_scope() as session:
            total = int(session.scalar(select(func.count(FlowPrediction.id))) or 0)
            suspicious = int(
                session.scalar(
                    select(func.count(FlowPrediction.id)).where(
                        func.upper(FlowPrediction.predicted_class).notin_(("BENIGN", "NORMAL"))
                    )
                )
                or 0
            )
            return {
                "total_predictions": total,
                "suspicious_predictions": suspicious,
                "benign_predictions": max(0, total - suspicious),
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

    def list_network_flows(
        self,
        *,
        capture_id: int | None = None,
        limit: int = 500,
    ) -> list[NetworkFlow]:
        """Return persisted bidirectional network flows, optionally filtered by capture ID."""
        with self.session_scope() as session:
            stmt = select(NetworkFlow)
            if capture_id is not None:
                stmt = stmt.where(NetworkFlow.capture_id == capture_id)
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

    def get_dataset_import(self, import_id: int) -> DatasetImport | None:
        """Return a specific DatasetImport record by primary key."""
        with self.session_scope() as session:
            return session.get(DatasetImport, import_id)

    # ------------------------------------------------------------------
    # ML Experiments, Model Registry & Flow Predictions (Phase 3)
    # ------------------------------------------------------------------

    def create_ml_experiment(
        self,
        *,
        dataset_import_id: int | None,
        job_id: int | None,
        model_name: str,
        model_type: str,
        algorithm: str,
        dataset_name: str,
        dataset_version: str,
        schema_version: str,
        random_seed: int,
        split_strategy: str,
        preprocessing_config: dict[str, Any],
        training_config: dict[str, Any],
    ) -> MLExperiment:
        """Create and persist a new ML experiment record."""
        with self.session_scope() as session:
            exp = MLExperiment(
                dataset_import_id=dataset_import_id,
                job_id=job_id,
                model_name=model_name,
                model_type=model_type,
                algorithm=algorithm,
                dataset_name=dataset_name,
                dataset_version=dataset_version,
                schema_version=schema_version,
                random_seed=random_seed,
                split_strategy=split_strategy,
                preprocessing_config_json=json.dumps(preprocessing_config, default=str),
                training_config_json=json.dumps(training_config, default=str),
                status="running",
            )
            session.add(exp)
            session.flush()
            session.refresh(exp)
            return exp

    def complete_ml_experiment(
        self,
        experiment_id: int,
        *,
        status: str,
        train_duration_sec: float | None = None,
        eval_duration_sec: float | None = None,
        dataset_rows: int = 0,
        feature_count: int = 0,
        class_distribution: dict[str, Any] | None = None,
        train_metrics: dict[str, Any] | None = None,
        val_metrics: dict[str, Any] | None = None,
        test_metrics: dict[str, Any] | None = None,
        feature_importance: list[dict[str, Any]] | None = None,
        decision_threshold: float | None = None,
        leakage_audit: dict[str, Any] | None = None,
        preprocessing_config: dict[str, Any] | None = None,
        error_message: str | None = None,
    ) -> None:
        """Finalize an ML experiment with evaluation metrics and leakage audit."""
        with self.session_scope() as session:
            exp = session.get(MLExperiment, experiment_id)
            if exp is None:
                return
            exp.status = status
            exp.train_duration_sec = train_duration_sec
            exp.eval_duration_sec = eval_duration_sec
            exp.dataset_rows = dataset_rows
            exp.feature_count = feature_count
            if class_distribution is not None:
                exp.class_distribution_json = json.dumps(class_distribution, default=str)
            if train_metrics is not None:
                exp.train_metrics_json = json.dumps(train_metrics, default=str)
            if val_metrics is not None:
                exp.val_metrics_json = json.dumps(val_metrics, default=str)
            if test_metrics is not None:
                exp.test_metrics_json = json.dumps(test_metrics, default=str)
            if feature_importance is not None:
                exp.feature_importance_json = json.dumps(feature_importance, default=str)
            exp.decision_threshold = decision_threshold
            if leakage_audit is not None:
                exp.leakage_audit_json = json.dumps(leakage_audit, default=str)
            if preprocessing_config is not None:
                exp.preprocessing_config_json = json.dumps(preprocessing_config, default=str)
            exp.error_message = error_message
            exp.completed_at = datetime.now(UTC)

    def register_trained_model(
        self,
        *,
        experiment_id: int,
        model_name: str,
        model_type: str,
        algorithm: str,
        schema_version: str,
        artifact_path: str,
        artifact_sha256: str,
        metadata_path: str,
        dataset_name: str,
        target_classes: list[str],
        feature_columns: list[str],
        validation_status: str,
        summary_metrics: dict[str, Any],
        set_active: bool = False,
    ) -> TrainedModel:
        """Persist a versioned model registry entry, incrementing version automatically."""
        with self.session_scope() as session:
            existing_count = int(
                session.scalar(
                    select(func.count(TrainedModel.id)).where(TrainedModel.model_name == model_name)
                )
                or 0
            )
            version_label = f"v{existing_count + 1}"
            if set_active:
                active_rows = session.scalars(
                    select(TrainedModel).where(
                        TrainedModel.model_type == model_type,
                        TrainedModel.is_active.is_(True),
                    )
                ).all()
                for row in active_rows:
                    row.is_active = False

            model = TrainedModel(
                experiment_id=experiment_id,
                model_name=model_name,
                model_version=version_label,
                model_type=model_type,
                algorithm=algorithm,
                schema_version=schema_version,
                artifact_path=artifact_path,
                artifact_sha256=artifact_sha256,
                metadata_path=metadata_path,
                dataset_name=dataset_name,
                target_classes_json=json.dumps(target_classes),
                feature_columns_json=json.dumps(feature_columns),
                validation_status=validation_status,
                is_active=set_active,
                summary_metrics_json=json.dumps(summary_metrics, default=str),
            )
            session.add(model)
            session.flush()
            session.refresh(model)
            return model

    def list_ml_experiments(self, limit: int = 50) -> list[MLExperiment]:
        """Return recent ML experiments ordered newest first."""
        with self.session_scope() as session:
            stmt = select(MLExperiment).order_by(MLExperiment.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_ml_experiment(self, experiment_id: int) -> MLExperiment | None:
        """Fetch an ML experiment by ID."""
        with self.session_scope() as session:
            return session.get(MLExperiment, experiment_id)

    def create_cross_dataset_evaluation(
        self,
        *,
        experiment_name: str,
        source_experiment_id: int | None,
        source_model_id: int | None,
        source_dataset_import_id: int | None,
        external_dataset_import_id: int | None,
        model_name: str,
        model_version: str,
        source_dataset_name: str,
        external_dataset_name: str,
        schema_version: str,
    ) -> CrossDatasetEvaluation:
        """Create and persist a CrossDatasetEvaluation audit record."""
        with self.session_scope() as session:
            record = CrossDatasetEvaluation(
                experiment_name=experiment_name,
                source_experiment_id=source_experiment_id,
                source_model_id=source_model_id,
                source_dataset_import_id=source_dataset_import_id,
                external_dataset_import_id=external_dataset_import_id,
                model_name=model_name,
                model_version=model_version,
                source_dataset_name=source_dataset_name,
                external_dataset_name=external_dataset_name,
                schema_version=schema_version,
                status="running",
            )
            session.add(record)
            session.flush()
            session.refresh(record)
            return record

    def complete_cross_dataset_evaluation(
        self,
        evaluation_id: int,
        *,
        status: str,
        train_duration_sec: float | None = None,
        eval_duration_sec: float | None = None,
        decision_threshold: float | None = None,
        label_mapping: dict[str, Any] | None = None,
        in_domain_metrics: dict[str, Any] | None = None,
        cross_metrics: dict[str, Any] | None = None,
        performance_delta: dict[str, Any] | None = None,
        confusion_matrix: dict[str, Any] | None = None,
        distribution_shift: dict[str, Any] | None = None,
        leakage_audit: dict[str, Any] | None = None,
        preprocessing_audit: dict[str, Any] | None = None,
        limitations: list[str] | None = None,
        error_message: str | None = None,
    ) -> None:
        """Finalize a CrossDatasetEvaluation record with full audit and metrics."""
        with self.session_scope() as session:
            rec = session.get(CrossDatasetEvaluation, evaluation_id)
            if rec is None:
                return
            rec.status = status
            rec.train_duration_sec = train_duration_sec
            rec.eval_duration_sec = eval_duration_sec
            rec.decision_threshold = decision_threshold
            if label_mapping is not None:
                rec.label_mapping_json = json.dumps(label_mapping, default=str)
            if in_domain_metrics is not None:
                rec.in_domain_metrics_json = json.dumps(in_domain_metrics, default=str)
            if cross_metrics is not None:
                rec.cross_metrics_json = json.dumps(cross_metrics, default=str)
            if performance_delta is not None:
                rec.performance_delta_json = json.dumps(performance_delta, default=str)
            if confusion_matrix is not None:
                rec.confusion_matrix_json = json.dumps(confusion_matrix, default=str)
            if distribution_shift is not None:
                rec.distribution_shift_json = json.dumps(distribution_shift, default=str)
            if leakage_audit is not None:
                rec.leakage_audit_json = json.dumps(leakage_audit, default=str)
            if preprocessing_audit is not None:
                rec.preprocessing_audit_json = json.dumps(preprocessing_audit, default=str)
            if limitations is not None:
                rec.limitations_json = json.dumps(limitations, default=str)
            rec.error_message = error_message
            rec.completed_at = datetime.now(UTC)

    def list_cross_dataset_evaluations(self, limit: int = 50) -> list[CrossDatasetEvaluation]:
        """Return cross-dataset generalization audits ordered newest first."""
        with self.session_scope() as session:
            stmt = (
                select(CrossDatasetEvaluation)
                .order_by(CrossDatasetEvaluation.id.desc())
                .limit(limit)
            )
            return list(session.scalars(stmt).all())

    def get_cross_dataset_evaluation(self, evaluation_id: int) -> CrossDatasetEvaluation | None:
        """Fetch a single CrossDatasetEvaluation by primary key."""
        with self.session_scope() as session:
            return session.get(CrossDatasetEvaluation, evaluation_id)

    def save_generalization_report(
        self,
        *,
        dataset_a_import_id: int | None,
        dataset_b_import_id: int | None,
        title: str,
        report: dict[str, Any],
    ) -> GeneralizationReportRecord:
        """Persist a completed ML generalization investigation report."""
        with self.session_scope() as session:
            rec = GeneralizationReportRecord(
                dataset_a_import_id=dataset_a_import_id,
                dataset_b_import_id=dataset_b_import_id,
                title=title,
                status="completed",
                report_json=json.dumps(report, default=str),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def list_generalization_reports(self, limit: int = 25) -> list[GeneralizationReportRecord]:
        """Return persisted Phase 3.5 generalization reports newest first."""
        with self.session_scope() as session:
            stmt = (
                select(GeneralizationReportRecord)
                .order_by(GeneralizationReportRecord.id.desc())
                .limit(limit)
            )
            return list(session.scalars(stmt).all())

    def get_generalization_report(self, report_id: int) -> GeneralizationReportRecord | None:
        """Fetch a single GeneralizationReportRecord by primary key."""
        with self.session_scope() as session:
            return session.get(GeneralizationReportRecord, report_id)

    def list_trained_models(self, limit: int = 50) -> list[TrainedModel]:
        """Return registered ML models ordered newest first."""
        with self.session_scope() as session:
            stmt = select(TrainedModel).order_by(TrainedModel.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_trained_model(self, model_id: int) -> TrainedModel | None:
        """Fetch a registered model by ID."""
        with self.session_scope() as session:
            return session.get(TrainedModel, model_id)

    def update_model_validation_status(
        self,
        model_id: int,
        *,
        validation_status: str,
        is_active: bool | None = None,
    ) -> None:
        """Update compatibility/validation status and active flag for a registered model."""
        with self.session_scope() as session:
            model = session.get(TrainedModel, model_id)
            if model is None:
                return
            model.validation_status = validation_status
            if is_active is not None:
                if is_active:
                    others = session.scalars(
                        select(TrainedModel).where(
                            TrainedModel.model_type == model.model_type,
                            TrainedModel.is_active.is_(True),
                        )
                    ).all()
                    for row in others:
                        row.is_active = False
                model.is_active = is_active

    def save_flow_predictions(self, predictions: list[dict[str, Any]]) -> int:
        """Batch-persist flow predictions linked to NetworkFlow, TrainedModel, and MLExperiment."""
        if not predictions:
            return 0
        with self.session_scope() as session:
            models = [
                FlowPrediction(
                    flow_id=item["flow_id"],
                    model_id=item["model_id"],
                    experiment_id=item.get("experiment_id"),
                    evaluation_uid=item.get("evaluation_uid"),
                    model_name=item["model_name"],
                    model_version=item["model_version"],
                    model_type=item["model_type"],
                    predicted_class=item["predicted_class"],
                    anomaly_score=item.get("anomaly_score"),
                    confidence_or_probability=item.get("confidence_or_probability"),
                    probabilities_json=(
                        json.dumps(item["probabilities"])
                        if item.get("probabilities") is not None
                        else None
                    ),
                    decision_threshold=item.get("decision_threshold"),
                    schema_compatibility_ok=bool(item.get("schema_compatibility_ok", True)),
                )
                for item in predictions
            ]
            for idx in range(0, len(models), self.BATCH_SIZE):
                session.add_all(models[idx : idx + self.BATCH_SIZE])
            return len(models)

    def get_latest_predictions_by_flow(
        self, flow_ids: list[int] | None = None
    ) -> dict[int, FlowPrediction]:
        """Return the most recent FlowPrediction keyed by flow_id."""
        with self.session_scope() as session:
            stmt = select(FlowPrediction).order_by(FlowPrediction.id.desc())
            if flow_ids is not None:
                if not flow_ids:
                    return {}
                stmt = stmt.where(FlowPrediction.flow_id.in_(flow_ids))
            rows = session.scalars(stmt).all()
            latest: dict[int, FlowPrediction] = {}
            for row in rows:
                if row.flow_id not in latest:
                    latest[row.flow_id] = row
            return latest

    def get_predictions_for_model(
        self, model_id: int, flow_ids: list[int] | None = None
    ) -> dict[int, FlowPrediction]:
        """Return the latest FlowPrediction per flow_id scoped strictly to model_id."""
        with self.session_scope() as session:
            stmt = (
                select(FlowPrediction)
                .where(FlowPrediction.model_id == model_id)
                .order_by(FlowPrediction.id.desc())
            )
            if flow_ids is not None:
                if not flow_ids:
                    return {}
                stmt = stmt.where(FlowPrediction.flow_id.in_(flow_ids))
            rows = session.scalars(stmt).all()
            latest: dict[int, FlowPrediction] = {}
            for row in rows:
                if row.flow_id not in latest:
                    latest[row.flow_id] = row
            return latest

    def list_flows_by_ids(
        self,
        flow_ids: list[int] | None = None,
        *,
        capture_id: int | None = None,
        limit: int = 500,
    ) -> list[NetworkFlow]:
        """Return NetworkFlow records for inference, filtered by IDs or capture_id."""
        with self.session_scope() as session:
            stmt = select(NetworkFlow)
            if flow_ids is not None:
                if not flow_ids:
                    return []
                stmt = stmt.where(NetworkFlow.id.in_(flow_ids))
            if capture_id is not None:
                stmt = stmt.where(NetworkFlow.capture_id == capture_id)
            stmt = stmt.order_by(NetworkFlow.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def verify_integrity(self, *, quick: bool = True) -> tuple[bool, str]:
        """Run SQLite PRAGMA quick_check or integrity_check cleanly."""
        pragma = "PRAGMA quick_check" if quick else "PRAGMA integrity_check"
        try:
            with self._engine.connect() as conn:
                rows = conn.execute(text(pragma)).fetchall()
            messages = [str(r[0]) for r in rows if r and r[0] is not None]
            ok = len(messages) == 1 and messages[0].lower() == "ok"
            return ok, "; ".join(messages) or "unknown"
        except SQLAlchemyError as exc:
            logger.error("SQLite integrity check failed: %s", exc)
            return False, str(exc)

    def health_check(self) -> bool:
        """Verify local SQLite connectivity and page integrity."""
        try:
            with self._engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            ok, detail = self.verify_integrity(quick=True)
            if not ok:
                logger.error("SQLite integrity check reported anomaly: %s", detail)
            return ok
        except SQLAlchemyError as exc:
            logger.error("SQLite health check failed: %s", exc)
            return False

    def recover_interrupted_runs(self) -> dict[str, int]:
        """Mark leftover 'running' jobs/experiments/evals from crashes as cleanly failed."""
        now = datetime.now(UTC)
        reason = "Interrupted by unexpected shutdown prior to completion."
        counts = {
            "processing_jobs": 0,
            "ml_experiments": 0,
            "cross_dataset_evaluations": 0,
            "agent_runs": 0,
            "investigations": 0,
            "incident_reports": 0,
        }
        with self.session_scope() as session:
            for job in session.scalars(
                select(ProcessingJob).where(ProcessingJob.status == "running")
            ).all():
                job.status = "failed"
                job.error_message = reason
                job.completed_at = now
                counts["processing_jobs"] += 1
            for exp in session.scalars(
                select(MLExperiment).where(MLExperiment.status == "running")
            ).all():
                exp.status = "failed"
                exp.error_message = reason
                exp.completed_at = now
                counts["ml_experiments"] += 1
            for ev in session.scalars(
                select(CrossDatasetEvaluation).where(CrossDatasetEvaluation.status == "running")
            ).all():
                ev.status = "failed"
                ev.error_message = reason
                ev.completed_at = now
                counts["cross_dataset_evaluations"] += 1
            for ar in session.scalars(
                select(AgentRunRecord).where(AgentRunRecord.status == "running")
            ).all():
                ar.status = "failed"
                ar.error_message = reason
                ar.completed_at = now
                counts["agent_runs"] += 1
            for inv in session.scalars(
                select(InvestigationRecord).where(InvestigationRecord.status == "running")
            ).all():
                inv.status = "failed"
                inv.error_message = reason
                inv.completed_at = now
                counts["investigations"] += 1
            for rep in session.scalars(
                select(IncidentReportRecord).where(IncidentReportRecord.status == "running")
            ).all():
                rep.status = "failed"
                rep.error_message = reason
                rep.completed_at = now
                counts["incident_reports"] += 1
        return counts

    # ------------------------------------------------------------------
    # Phase 4: Individual AI Agent Execution Persistence
    # ------------------------------------------------------------------

    def create_agent_run(
        self,
        *,
        agent_id: str,
        agent_name: str,
        job_id: int | None,
        input_payload: dict[str, Any],
        execution_mode: str = "deterministic_fallback",
        llm_model: str | None = None,
    ) -> AgentRunRecord:
        """Create a new running AgentRunRecord in SQLite."""
        with self.session_scope() as session:
            record = AgentRunRecord(
                agent_id=agent_id,
                agent_name=agent_name,
                job_id=job_id,
                status="running",
                execution_mode=execution_mode,
                llm_used=False,
                llm_model=llm_model,
                input_json=json.dumps(input_payload, default=str),
            )
            session.add(record)
            session.flush()
            session.refresh(record)
            return record

    def complete_agent_run(
        self,
        run_id: int,
        *,
        status: str,
        execution_mode: str | None = None,
        llm_used: bool = False,
        llm_model: str | None = None,
        llm_status_note: str = "",
        summary: str = "",
        findings: list[dict[str, Any]] | None = None,
        evidence: list[dict[str, Any]] | None = None,
        reasoning_steps: list[str] | None = None,
        metrics: dict[str, Any] | None = None,
        warnings: list[str] | None = None,
        error_message: str | None = None,
        duration_sec: float | None = None,
    ) -> AgentRunRecord | None:
        """Update an existing AgentRunRecord with completion results or failure diagnostics."""
        with self.session_scope() as session:
            record = session.get(AgentRunRecord, run_id)
            if record is None:
                return None
            record.status = status
            if execution_mode is not None:
                record.execution_mode = execution_mode
            record.llm_used = llm_used
            if llm_model is not None:
                record.llm_model = llm_model
            record.llm_status_note = redact_sensitive_text(llm_status_note)
            record.summary = redact_sensitive_text(summary)
            findings_list = redact_nested_value(findings or [])
            evidence_list = redact_nested_value(evidence or [])
            record.findings_count = len(findings_list)
            record.evidence_count = len(evidence_list)
            record.findings_json = json.dumps(findings_list, default=str)
            record.evidence_json = json.dumps(evidence_list, default=str)
            record.reasoning_json = json.dumps(
                redact_nested_value(reasoning_steps or []), default=str
            )
            record.metrics_json = json.dumps(redact_nested_value(metrics or {}), default=str)
            record.warnings_json = json.dumps(redact_nested_value(warnings or []), default=str)
            record.error_message = (
                redact_sensitive_text(error_message) if error_message is not None else None
            )
            record.duration_sec = duration_sec
            record.completed_at = datetime.now(UTC)
            session.flush()
            session.refresh(record)
            return record

    def list_agent_runs(
        self, *, agent_id: str | None = None, limit: int = 50
    ) -> list[AgentRunRecord]:
        """Return persisted AgentRunRecord entries ordered newest first."""
        with self.session_scope() as session:
            stmt = select(AgentRunRecord)
            if agent_id:
                stmt = stmt.where(AgentRunRecord.agent_id == agent_id)
            stmt = stmt.order_by(AgentRunRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_agent_run(self, run_id: int) -> AgentRunRecord | None:
        """Fetch an individual AgentRunRecord by primary key."""
        with self.session_scope() as session:
            return session.get(AgentRunRecord, run_id)

    # ------------------------------------------------------------------
    # Phase 5: LangGraph Coordinated Investigation Persistence
    # ------------------------------------------------------------------

    def create_investigation(
        self,
        *,
        investigation_uid: str,
        job_id: int | None,
        title: str,
        request_type: str,
        trigger_source: str,
        focus_indicator: str,
        max_steps: int,
        request_payload: dict[str, Any],
        available_context: dict[str, Any],
    ) -> InvestigationRecord:
        """Persist a new running InvestigationRecord."""
        with self.session_scope() as session:
            record = InvestigationRecord(
                investigation_uid=investigation_uid,
                job_id=job_id,
                title=title,
                request_type=request_type,
                trigger_source=trigger_source,
                status="running",
                focus_indicator=focus_indicator,
                max_steps=max_steps,
                request_payload_json=json.dumps(request_payload, default=str),
                available_context_json=json.dumps(available_context, default=str),
            )
            session.add(record)
            session.flush()
            session.refresh(record)
            return record

    def complete_investigation(
        self,
        investigation_id: int,
        *,
        status: str,
        steps_executed: int = 0,
        execution_sequence: list[dict[str, Any]] | None = None,
        supervisor_decisions: list[dict[str, Any]] | None = None,
        agent_results: dict[str, Any] | None = None,
        evidence_refs: list[dict[str, Any]] | None = None,
        correlated_findings: list[dict[str, Any]] | None = None,
        recommendations: list[dict[str, Any]] | None = None,
        missing_evidence: list[str] | None = None,
        consolidated_summary: str = "",
        model_id: int | None = None,
        model_name: str | None = None,
        model_version: str | None = None,
        evaluated_flow_count: int = 0,
        suspicious_flow_count: int = 0,
        prediction_summary: dict[str, Any] | None = None,
        epistemic_sections: dict[str, Any] | None = None,
        correlated_entities: list[dict[str, Any]] | None = None,
        confidence_assessment: dict[str, Any] | None = None,
        llm_used: bool = False,
        llm_model: str | None = None,
        warnings: list[str] | None = None,
        error_message: str | None = None,
        duration_sec: float | None = None,
    ) -> InvestigationRecord | None:
        """Finalize an InvestigationRecord with execution timeline, ML context, and findings."""
        with self.session_scope() as session:
            record = session.get(InvestigationRecord, investigation_id)
            if record is None:
                return None
            corr_list = correlated_findings or []
            ev_list = evidence_refs or []
            rec_list = recommendations or []
            record.status = status
            record.steps_executed = steps_executed
            record.execution_sequence_json = json.dumps(execution_sequence or [], default=str)
            record.supervisor_decisions_json = json.dumps(supervisor_decisions or [], default=str)
            record.agent_results_json = json.dumps(agent_results or {}, default=str)
            record.evidence_refs_json = json.dumps(ev_list, default=str)
            record.correlated_findings_json = json.dumps(corr_list, default=str)
            record.recommendations_json = json.dumps(rec_list, default=str)
            record.missing_evidence_json = json.dumps(missing_evidence or [], default=str)
            record.consolidated_summary = consolidated_summary
            record.findings_count = len(corr_list)
            record.evidence_count = len(ev_list)
            record.recommendations_count = len(rec_list)
            record.model_id = model_id
            record.model_name = model_name
            record.model_version = model_version
            record.evaluated_flow_count = evaluated_flow_count
            record.suspicious_flow_count = suspicious_flow_count
            record.prediction_summary_json = json.dumps(prediction_summary or {}, default=str)
            record.epistemic_sections_json = json.dumps(epistemic_sections or {}, default=str)
            record.correlated_entities_json = json.dumps(correlated_entities or [], default=str)
            record.confidence_assessment_json = json.dumps(confidence_assessment or {}, default=str)
            record.llm_used = llm_used
            record.llm_model = llm_model
            record.warnings_json = json.dumps(warnings or [], default=str)
            record.error_message = error_message
            record.duration_sec = duration_sec
            record.completed_at = datetime.now(UTC)
            session.flush()
            session.refresh(record)
            return record

    def list_investigations(self, limit: int = 50) -> list[InvestigationRecord]:
        """Return orchestrated InvestigationRecord entries ordered newest first."""
        with self.session_scope() as session:
            stmt = select(InvestigationRecord).order_by(InvestigationRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_investigation(self, investigation_id: int) -> InvestigationRecord | None:
        """Fetch an individual InvestigationRecord by primary key."""
        with self.session_scope() as session:
            return session.get(InvestigationRecord, investigation_id)

    # ------------------------------------------------------------------
    # Phase 7: Incident Lifecycle, Evidence, Notes, History & Reports
    # ------------------------------------------------------------------

    def create_incident(
        self,
        *,
        title: str,
        description: str,
        category: str,
        severity: str,
        status: str,
        confirmation_state: str,
        assigned_analyst: str,
        primary_investigation_id: int | None = None,
        linked_investigation_ids: list[int] | None = None,
        first_detected_at: datetime | None = None,
        actor: str = "Local Analyst",
        creation_detail: str = "Incident created.",
    ) -> IncidentRecord:
        """Create and persist a new IncidentRecord along with its creation history entry."""
        now = datetime.now(UTC)
        linked = list(dict.fromkeys(linked_investigation_ids or []))
        if primary_investigation_id is not None and primary_investigation_id not in linked:
            linked.insert(0, primary_investigation_id)

        with self.session_scope() as session:
            record = IncidentRecord(
                title=title,
                description=description,
                category=category,
                severity=severity,
                status=status,
                confirmation_state=confirmation_state,
                assigned_analyst=assigned_analyst,
                primary_investigation_id=primary_investigation_id,
                linked_investigation_ids_json=json.dumps(linked),
                first_detected_at=first_detected_at or now,
                created_at=now,
                updated_at=now,
                closed_at=now if status == "Closed" else None,
            )
            session.add(record)
            session.flush()
            session.add(
                IncidentHistoryRecord(
                    incident_id=record.id,
                    event_type="incident_created",
                    actor=actor,
                    previous_value=None,
                    new_value=f"{status} | {severity} | {confirmation_state}",
                    detail=creation_detail,
                    created_at=now,
                )
            )
            session.flush()
            session.refresh(record)
            return record

    def get_incident(self, incident_id: int) -> IncidentRecord | None:
        """Fetch an IncidentRecord by primary key."""
        with self.session_scope() as session:
            return session.get(IncidentRecord, incident_id)

    def get_incident_by_uid(self, incident_uid: str) -> IncidentRecord | None:
        """Fetch an IncidentRecord by its unique incident_uid."""
        with self.session_scope() as session:
            return session.scalar(
                select(IncidentRecord).where(IncidentRecord.incident_uid == incident_uid)
            )

    def list_incidents(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        """Return IncidentRecord rows ordered by most recently updated first."""
        with self.session_scope() as session:
            stmt = select(IncidentRecord)
            if status and status != "ALL":
                stmt = stmt.where(IncidentRecord.status == status)
            if severity and severity != "ALL":
                stmt = stmt.where(IncidentRecord.severity == severity)
            stmt = stmt.order_by(IncidentRecord.updated_at.desc(), IncidentRecord.id.desc()).limit(
                limit
            )
            return list(session.scalars(stmt).all())

    def update_incident(
        self,
        incident_id: int,
        *,
        title: str | None = None,
        description: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        confirmation_state: str | None = None,
        assigned_analyst: str | None = None,
        actor: str = "Local Analyst",
        reason: str = "",
    ) -> IncidentRecord | None:
        """Update incident lifecycle fields and append immutable history transitions."""
        now = datetime.now(UTC)
        with self.session_scope() as session:
            record = session.get(IncidentRecord, incident_id)
            if record is None:
                return None

            changes: list[tuple[str, str | None, str | None]] = []
            if title is not None and title != record.title:
                changes.append(("title_changed", record.title, title))
                record.title = title
            if description is not None and description != record.description:
                changes.append(("description_updated", None, None))
                record.description = description
            if category is not None and category != record.category:
                changes.append(("category_changed", record.category, category))
                record.category = category
            if severity is not None and severity != record.severity:
                changes.append(("severity_changed", record.severity, severity))
                record.severity = severity
            if status is not None and status != record.status:
                changes.append(("status_changed", record.status, status))
                record.status = status
                record.closed_at = now if status == "Closed" else None
            if confirmation_state is not None and confirmation_state != record.confirmation_state:
                changes.append(
                    ("confirmation_changed", record.confirmation_state, confirmation_state)
                )
                record.confirmation_state = confirmation_state
            if assigned_analyst is not None and assigned_analyst != record.assigned_analyst:
                changes.append(("analyst_assigned", record.assigned_analyst, assigned_analyst))
                record.assigned_analyst = assigned_analyst

            if changes:
                record.updated_at = now
                for ev_type, prev_v, new_v in changes:
                    session.add(
                        IncidentHistoryRecord(
                            incident_id=record.id,
                            event_type=ev_type,
                            actor=actor,
                            previous_value=prev_v,
                            new_value=new_v,
                            detail=reason or f"Updated {ev_type.replace('_', ' ')}.",
                            created_at=now,
                        )
                    )
            session.flush()
            session.refresh(record)
            return record

    def link_investigation_to_incident(
        self,
        incident_id: int,
        investigation_id: int,
        *,
        actor: str = "Local Analyst",
    ) -> tuple[IncidentRecord | None, bool]:
        """Associate an additional InvestigationRecord ID to an incident idempotently."""
        now = datetime.now(UTC)
        with self.session_scope() as session:
            record = session.get(IncidentRecord, incident_id)
            if record is None:
                return None, False
            try:
                linked = json.loads(record.linked_investigation_ids_json or "[]")
            except json.JSONDecodeError:
                linked = []
            if not isinstance(linked, list):
                linked = []
            added = investigation_id not in linked
            if added:
                linked.append(investigation_id)
                if record.primary_investigation_id is None:
                    record.primary_investigation_id = investigation_id
                record.linked_investigation_ids_json = json.dumps(linked)
                record.updated_at = now
                session.add(
                    IncidentHistoryRecord(
                        incident_id=record.id,
                        event_type="investigation_linked",
                        actor=actor,
                        previous_value=None,
                        new_value=f"investigation#{investigation_id}",
                        detail=f"Linked investigation #{investigation_id} to incident.",
                        created_at=now,
                    )
                )
            session.flush()
            session.refresh(record)
            return record, added

    def add_incident_evidence_batch(
        self,
        incident_id: int,
        items: list[dict[str, Any]],
    ) -> int:
        """Persist traceable evidence records for an incident without duplicating origins."""
        if not items:
            return 0
        with self.session_scope() as session:
            existing_rows = session.execute(
                select(
                    IncidentEvidenceRecord.source_agent_or_subsystem,
                    IncidentEvidenceRecord.original_source_ref,
                    IncidentEvidenceRecord.evidence_type,
                ).where(IncidentEvidenceRecord.incident_id == incident_id)
            ).all()
            seen = {(r[0], r[1], r[2]) for r in existing_rows}

            created = 0
            for item in items:
                key = (
                    str(item["source_agent_or_subsystem"]),
                    str(item["original_source_ref"]),
                    str(item["evidence_type"]),
                )
                if key in seen:
                    continue
                seen.add(key)
                session.add(
                    IncidentEvidenceRecord(
                        incident_id=incident_id,
                        investigation_id=item.get("investigation_id"),
                        evidence_type=key[2],
                        epistemic_tier=str(item["epistemic_tier"]),
                        source_agent_or_subsystem=key[0],
                        original_source_ref=key[1],
                        timestamp_utc=item.get("timestamp_utc"),
                        description=str(item.get("description", "")),
                        payload_json=json.dumps(item.get("payload") or {}, default=str),
                        sha256_hash=str(item["sha256_hash"]),
                        is_analyst_generated=bool(item.get("is_analyst_generated", False)),
                    )
                )
                created += 1
            return created

    def list_incident_evidence(
        self,
        incident_id: int,
        *,
        epistemic_tier: str | None = None,
    ) -> list[IncidentEvidenceRecord]:
        """Return centralized evidence items associated with one incident."""
        with self.session_scope() as session:
            stmt = select(IncidentEvidenceRecord).where(
                IncidentEvidenceRecord.incident_id == incident_id
            )
            if epistemic_tier and epistemic_tier != "ALL":
                stmt = stmt.where(IncidentEvidenceRecord.epistemic_tier == epistemic_tier)
            stmt = stmt.order_by(IncidentEvidenceRecord.id.asc())
            return list(session.scalars(stmt).all())

    def add_incident_note(
        self,
        *,
        incident_id: int,
        note_type: str,
        author: str,
        content: str,
        referenced_evidence_uids: list[str] | None = None,
    ) -> IncidentNoteRecord:
        """Persist an analyst note or conclusion and record it in incident history."""
        now = datetime.now(UTC)
        with self.session_scope() as session:
            record = IncidentNoteRecord(
                incident_id=incident_id,
                note_type=note_type,
                author=author,
                content=content,
                referenced_evidence_uids_json=json.dumps(referenced_evidence_uids or []),
                created_at=now,
            )
            session.add(record)
            inc = session.get(IncidentRecord, incident_id)
            if inc is not None:
                inc.updated_at = now
            session.flush()
            session.add(
                IncidentHistoryRecord(
                    incident_id=incident_id,
                    event_type="analyst_note_added",
                    actor=author,
                    previous_value=None,
                    new_value=note_type,
                    detail=content[:200],
                    created_at=now,
                )
            )
            session.flush()
            session.refresh(record)
            return record

    def list_incident_notes(self, incident_id: int) -> list[IncidentNoteRecord]:
        """Return analyst notes & conclusions ordered newest first."""
        with self.session_scope() as session:
            stmt = (
                select(IncidentNoteRecord)
                .where(IncidentNoteRecord.incident_id == incident_id)
                .order_by(IncidentNoteRecord.id.desc())
            )
            return list(session.scalars(stmt).all())

    def add_incident_history(
        self,
        *,
        incident_id: int,
        event_type: str,
        actor: str,
        previous_value: str | None = None,
        new_value: str | None = None,
        detail: str = "",
    ) -> IncidentHistoryRecord:
        """Append an explicit audit event to IncidentHistoryRecord."""
        with self.session_scope() as session:
            entry = IncidentHistoryRecord(
                incident_id=incident_id,
                event_type=event_type,
                actor=actor,
                previous_value=previous_value,
                new_value=new_value,
                detail=detail,
            )
            session.add(entry)
            session.flush()
            session.refresh(entry)
            return entry

    def list_incident_history(self, incident_id: int) -> list[IncidentHistoryRecord]:
        """Return audit history entries for an incident ordered newest first."""
        with self.session_scope() as session:
            stmt = (
                select(IncidentHistoryRecord)
                .where(IncidentHistoryRecord.incident_id == incident_id)
                .order_by(IncidentHistoryRecord.id.desc())
            )
            return list(session.scalars(stmt).all())

    def find_matching_report(
        self,
        *,
        incident_id: int,
        report_format: str,
        content_digest: str,
    ) -> IncidentReportRecord | None:
        """Return a completed identical report if one already exists for this digest."""
        with self.session_scope() as session:
            stmt = (
                select(IncidentReportRecord)
                .where(
                    IncidentReportRecord.incident_id == incident_id,
                    IncidentReportRecord.report_format == report_format,
                    IncidentReportRecord.content_digest == content_digest,
                    IncidentReportRecord.status == "completed",
                )
                .order_by(IncidentReportRecord.id.desc())
                .limit(1)
            )
            return session.scalar(stmt)

    def create_incident_report(
        self,
        *,
        incident_id: int,
        job_id: int | None,
        report_format: str,
        content_digest: str,
        metadata: dict[str, Any] | None = None,
    ) -> IncidentReportRecord:
        """Create a running IncidentReportRecord tracking PDF or JSON generation."""
        with self.session_scope() as session:
            rec = IncidentReportRecord(
                incident_id=incident_id,
                job_id=job_id,
                report_format=report_format,
                status="running",
                content_digest=content_digest,
                metadata_json=json.dumps(metadata or {}, default=str),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def complete_incident_report(
        self,
        report_id: int,
        *,
        status: str,
        file_path: str = "",
        file_name: str = "",
        file_size_bytes: int = 0,
        sha256_hash: str = "",
        metadata: dict[str, Any] | None = None,
        error_message: str | None = None,
    ) -> IncidentReportRecord | None:
        """Finalize an IncidentReportRecord with file location and SHA-256 integrity."""
        with self.session_scope() as session:
            rec = session.get(IncidentReportRecord, report_id)
            if rec is None:
                return None
            rec.status = status
            rec.file_path = file_path
            rec.file_name = file_name
            rec.file_size_bytes = file_size_bytes
            rec.sha256_hash = sha256_hash
            if metadata is not None:
                rec.metadata_json = json.dumps(metadata, default=str)
            rec.error_message = error_message
            rec.completed_at = datetime.now(UTC)
            session.flush()
            session.refresh(rec)
            return rec

    def list_incident_reports(
        self, *, incident_id: int | None = None, limit: int = 100
    ) -> list[IncidentReportRecord]:
        """Return generated IncidentReportRecord entries ordered newest first."""
        with self.session_scope() as session:
            stmt = select(IncidentReportRecord)
            if incident_id is not None:
                stmt = stmt.where(IncidentReportRecord.incident_id == incident_id)
            stmt = stmt.order_by(IncidentReportRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_incident_report(self, report_id: int) -> IncidentReportRecord | None:
        """Fetch an IncidentReportRecord by primary key."""
        with self.session_scope() as session:
            return session.get(IncidentReportRecord, report_id)

    def query_flow_predictions(
        self,
        *,
        search_text: str = "",
        predicted_class: str = "ALL",
        model_id: int | None = None,
        protocol: str = "ALL",
        date_from: datetime | None = None,
        date_to: datetime | None = None,
        suspicious_only: bool = False,
        limit: int = 250,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Search and filter persisted FlowPrediction + NetworkFlow rows with aggregates."""
        safe_limit = max(1, min(500, int(limit)))
        safe_offset = max(0, int(offset))
        with self.session_scope() as session:
            base_stmt = select(FlowPrediction, NetworkFlow).join(
                NetworkFlow, FlowPrediction.flow_id == NetworkFlow.id
            )
            filters: list[Any] = []
            if model_id is not None:
                filters.append(FlowPrediction.model_id == int(model_id))
            if predicted_class and predicted_class != "ALL":
                filters.append(FlowPrediction.predicted_class == predicted_class)
            if suspicious_only:
                filters.append(
                    func.upper(FlowPrediction.predicted_class).notin_(("BENIGN", "NORMAL"))
                )
            if protocol and protocol != "ALL":
                filters.append(NetworkFlow.protocol == protocol)
            if date_from is not None:
                filters.append(FlowPrediction.predicted_at >= date_from)
            if date_to is not None:
                filters.append(FlowPrediction.predicted_at <= date_to)
            term = search_text.strip()
            if term:
                needle = f"%{term}%"
                search_clause = (
                    NetworkFlow.src_ip.ilike(needle)
                    | NetworkFlow.dst_ip.ilike(needle)
                    | FlowPrediction.predicted_class.ilike(needle)
                    | FlowPrediction.model_name.ilike(needle)
                )
                if term.isdigit():
                    search_clause = search_clause | (NetworkFlow.id == int(term))
                filters.append(search_clause)

            filtered_count_stmt = (
                select(func.count(FlowPrediction.id))
                .join(NetworkFlow, FlowPrediction.flow_id == NetworkFlow.id)
                .where(*filters)
            )
            total_matching = int(session.scalar(filtered_count_stmt) or 0)

            summary_stmt = (
                select(
                    FlowPrediction.predicted_class,
                    func.count(FlowPrediction.id),
                )
                .join(NetworkFlow, FlowPrediction.flow_id == NetworkFlow.id)
                .where(*filters)
                .group_by(FlowPrediction.predicted_class)
            )
            class_dist: dict[str, int] = {}
            suspicious_matching = 0
            benign_matching = 0
            for cls_name, cnt in session.execute(summary_stmt).all():
                c_int = int(cnt or 0)
                class_dist[str(cls_name)] = c_int
                if str(cls_name).upper() in ("BENIGN", "NORMAL"):
                    benign_matching += c_int
                else:
                    suspicious_matching += c_int

            distinct_classes = [
                str(r)
                for r in session.scalars(
                    select(FlowPrediction.predicted_class)
                    .distinct()
                    .order_by(FlowPrediction.predicted_class.asc())
                ).all()
                if r
            ]
            distinct_protocols = [
                str(r)
                for r in session.scalars(
                    select(NetworkFlow.protocol).distinct().order_by(NetworkFlow.protocol.asc())
                ).all()
                if r
            ]

            rows_stmt = (
                base_stmt.where(*filters)
                .order_by(FlowPrediction.predicted_at.desc(), FlowPrediction.id.desc())
                .offset(safe_offset)
                .limit(safe_limit)
            )
            rows_payload: list[dict[str, Any]] = []
            for pred, flow in session.execute(rows_stmt).all():
                rows_payload.append(
                    {
                        "prediction_id": pred.id,
                        "prediction_uid": pred.prediction_uid,
                        "flow_id": flow.id,
                        "flow_uid": flow.flow_uid,
                        "capture_id": flow.capture_id,
                        "src_ip": flow.src_ip,
                        "dst_ip": flow.dst_ip,
                        "src_port": flow.src_port,
                        "dst_port": flow.dst_port,
                        "protocol": flow.protocol,
                        "duration_sec": flow.duration_sec,
                        "total_packets": flow.total_packets,
                        "total_bytes": flow.total_bytes,
                        "model_id": pred.model_id,
                        "experiment_id": pred.experiment_id,
                        "evaluation_uid": pred.evaluation_uid,
                        "model_name": pred.model_name,
                        "model_version": pred.model_version,
                        "model_type": pred.model_type,
                        "predicted_class": pred.predicted_class,
                        "anomaly_score": pred.anomaly_score,
                        "confidence_or_probability": pred.confidence_or_probability,
                        "decision_threshold": pred.decision_threshold,
                        "schema_compatibility_ok": pred.schema_compatibility_ok,
                        "predicted_at": (
                            pred.predicted_at.isoformat(timespec="seconds")
                            if pred.predicted_at
                            else ""
                        ),
                    }
                )

            timeline_stmt = (
                select(FlowPrediction.predicted_at, FlowPrediction.predicted_class)
                .join(NetworkFlow, FlowPrediction.flow_id == NetworkFlow.id)
                .where(*filters)
                .order_by(FlowPrediction.predicted_at.desc())
                .limit(1000)
            )
            bucket_counts: dict[str, dict[str, int]] = {}
            for ts, cls_name in session.execute(timeline_stmt).all():
                if ts is None:
                    continue
                key = ts.strftime("%Y-%m-%d %H:%M")
                entry = bucket_counts.setdefault(key, {"benign": 0, "suspicious": 0})
                if str(cls_name).upper() in ("BENIGN", "NORMAL"):
                    entry["benign"] += 1
                else:
                    entry["suspicious"] += 1
            timeline = [{"bucket": k, **v} for k, v in sorted(bucket_counts.items())[-40:]]

            return {
                "rows": rows_payload,
                "total_matching": total_matching,
                "suspicious_matching": suspicious_matching,
                "benign_matching": benign_matching,
                "class_distribution": class_dist,
                "distinct_classes": distinct_classes,
                "distinct_protocols": distinct_protocols,
                "timeline": timeline,
            }

    def get_detection_detail_bundle(self, prediction_id: int) -> dict[str, Any] | None:
        """Fetch FlowPrediction, NetworkFlow, FlowFeature, model/experiment, and links."""
        with self.session_scope() as session:
            pred = session.get(FlowPrediction, int(prediction_id))
            if pred is None:
                return None
            flow = session.get(NetworkFlow, pred.flow_id)
            feature = session.scalar(
                select(FlowFeature).where(FlowFeature.flow_id == pred.flow_id).limit(1)
            )
            model = session.get(TrainedModel, pred.model_id)
            experiment = (
                session.get(MLExperiment, pred.experiment_id)
                if pred.experiment_id is not None
                else None
            )

            flow_id_str = str(pred.flow_id)
            src_ip = flow.src_ip if flow is not None else ""
            dst_ip = flow.dst_ip if flow is not None else ""

            ev_stmt = select(IncidentEvidenceRecord).order_by(IncidentEvidenceRecord.id.desc())
            all_ev = list(session.scalars(ev_stmt.limit(300)).all())
            related_evidence = [
                ev
                for ev in all_ev
                if pred.prediction_uid in (ev.original_source_ref or "")
                or pred.prediction_uid in (ev.payload_json or "")
                or f"flow:{flow_id_str}" in (ev.original_source_ref or "")
                or (
                    src_ip
                    and (src_ip in (ev.description or "") or src_ip in (ev.payload_json or ""))
                )
                or (
                    dst_ip
                    and (dst_ip in (ev.description or "") or dst_ip in (ev.payload_json or ""))
                )
            ][:30]

            related_inc_ids = {ev.incident_id for ev in related_evidence}
            related_incidents: list[IncidentRecord] = []
            if related_inc_ids:
                related_incidents = list(
                    session.scalars(
                        select(IncidentRecord)
                        .where(IncidentRecord.id.in_(related_inc_ids))
                        .order_by(IncidentRecord.id.desc())
                    ).all()
                )

            inv_candidates = list(
                session.scalars(
                    select(InvestigationRecord).order_by(InvestigationRecord.id.desc()).limit(50)
                ).all()
            )
            related_investigations = [
                inv
                for inv in inv_candidates
                if inv.model_id == pred.model_id
                or pred.prediction_uid in (inv.evidence_refs_json or "")
                or (src_ip and src_ip in (inv.correlated_entities_json or ""))
                or (dst_ip and dst_ip in (inv.correlated_entities_json or ""))
            ][:15]

            agent_candidates = list(
                session.scalars(
                    select(AgentRunRecord)
                    .where(AgentRunRecord.agent_id.in_(("threat_detection", "network_monitoring")))
                    .order_by(AgentRunRecord.id.desc())
                    .limit(20)
                ).all()
            )
            related_agent_runs: list[AgentRunRecord] = []
            for run in agent_candidates:
                blob = f"{run.summary} {run.findings_json} {run.evidence_json}"
                if (
                    pred.prediction_uid in blob
                    or (flow is not None and str(flow.id) in blob)
                    or (src_ip and src_ip in blob)
                ):
                    related_agent_runs.append(run)
                if len(related_agent_runs) >= 10:
                    break

            return {
                "prediction": pred,
                "flow": flow,
                "flow_feature": feature,
                "model": model,
                "experiment": experiment,
                "related_evidence": related_evidence,
                "related_incidents": related_incidents,
                "related_investigations": related_investigations,
                "related_agent_runs": related_agent_runs,
            }

    def get_dashboard_posture_details(self) -> dict[str, Any]:
        """Aggregate real operational posture details for Command Center drill-downs."""
        with self.session_scope() as session:
            sev_rows = session.execute(
                select(IncidentRecord.severity, func.count(IncidentRecord.id)).group_by(
                    IncidentRecord.severity
                )
            ).all()
            severity_dist = {str(s): int(c or 0) for s, c in sev_rows}
            confirmed_inc = int(
                session.scalar(
                    select(func.count(IncidentRecord.id)).where(
                        IncidentRecord.confirmation_state == "Confirmed"
                    )
                )
                or 0
            )
            suspected_inc = int(
                session.scalar(
                    select(func.count(IncidentRecord.id)).where(
                        IncidentRecord.confirmation_state == "Suspected"
                    )
                )
                or 0
            )
            jobs = list(
                session.scalars(
                    select(ProcessingJob).order_by(ProcessingJob.id.desc()).limit(10)
                ).all()
            )
            failed_jobs = int(
                session.scalar(
                    select(func.count(ProcessingJob.id)).where(ProcessingJob.status == "failed")
                )
                or 0
            )
            running_jobs = int(
                session.scalar(
                    select(func.count(ProcessingJob.id)).where(ProcessingJob.status == "running")
                )
                or 0
            )
            recent_preds = session.execute(
                select(FlowPrediction, NetworkFlow)
                .join(NetworkFlow, FlowPrediction.flow_id == NetworkFlow.id)
                .order_by(FlowPrediction.predicted_at.desc(), FlowPrediction.id.desc())
                .limit(8)
            ).all()
            recent_detections = [
                {
                    "prediction_id": p.id,
                    "flow_id": f.id,
                    "src_ip": f.src_ip,
                    "dst_ip": f.dst_ip,
                    "protocol": f.protocol,
                    "predicted_class": p.predicted_class,
                    "model_name": p.model_name,
                    "predicted_at": (
                        p.predicted_at.strftime("%Y-%m-%d %H:%M:%S") if p.predicted_at else ""
                    ),
                }
                for p, f in recent_preds
            ]
            return {
                "incident_severity_distribution": severity_dist,
                "confirmed_incidents": confirmed_inc,
                "suspected_incidents": suspected_inc,
                "recent_jobs": jobs,
                "failed_jobs": failed_jobs,
                "running_jobs": running_jobs,
                "recent_detections": recent_detections,
            }

    def _create_pre_upgrade_backup(self, prior_schema: str) -> Path | None:
        """Create a consistent SQLite backup before upgrading schema versions."""
        try:
            backup_dir = self.database_path.parent / "backups"
            backup_dir.mkdir(parents=True, exist_ok=True)
            safe_ver = re.sub(r"[^A-Za-z0-9._-]+", "_", prior_schema)
            stamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
            dest = backup_dir / f"pre_upgrade_{safe_ver}_{stamp}.db"
            with (
                contextlib.closing(sqlite3.connect(self.database_path)) as src_conn,
                contextlib.closing(sqlite3.connect(dest)) as dst_conn,
            ):
                src_conn.backup(dst_conn)
            existing = sorted(backup_dir.glob("pre_upgrade_*.db"))
            for old in existing[:-3]:
                old.unlink(missing_ok=True)
            return dest
        except Exception as exc:
            logger.warning("Pre-upgrade DB backup skipped: %s", exc)
            return None

    def rollback_phase9_schema(self, *, target_version: str = "7.0.0-phase7") -> None:
        """Cleanly roll back Phase 9 additive tables without touching Phase 1-8 records."""
        phase9_tables = (
            "correlation_links",
            "correlation_runs",
            "threat_intel_iocs",
            "threat_intel_feeds",
            "detection_feedback",
            "ml_evaluation_reports",
        )
        with self._engine.begin() as conn:
            for tbl in phase9_tables:
                conn.execute(text(f"DROP TABLE IF EXISTS {tbl}"))
        with self.session_scope() as session:
            self._upsert_metadata(session, "schema_version", target_version, "system")

    def rollback_phase10_schema(self, *, target_version: str = "9.0.0-phase9") -> None:
        """Cleanly roll back Phase 10 additive tables without touching Phase 1-9 records."""
        phase10_tables = (
            "curated_training_samples",
            "case_milestones",
            "case_checklist_items",
            "incident_risk_assessments",
            "entity_relations",
            "asset_entities",
            "rule_matches",
            "detection_rules",
            "live_capture_sessions",
        )
        with self._engine.begin() as conn:
            for tbl in phase10_tables:
                conn.execute(text(f"DROP TABLE IF EXISTS {tbl}"))
        with self.session_scope() as session:
            self._upsert_metadata(session, "schema_version", target_version, "system")

    # ------------------------------------------------------------------
    # Phase 9: Advanced ML Evaluations, Detection Feedback, TI & Correlation
    # ------------------------------------------------------------------

    def save_model_evaluation_report(
        self,
        *,
        model_id: int,
        dataset_import_id: int | None,
        model_name: str,
        model_version: str,
        dataset_name: str,
        sample_count: int,
        decision_threshold: float | None,
        calibrated_used: bool,
        calibration_method: str,
        accuracy: float | None,
        precision_weighted: float | None,
        recall_weighted: float | None,
        f1_weighted: float | None,
        f1_macro: float | None,
        roc_auc: float | None,
        pr_auc: float | None,
        brier_score: float | None,
        ece_score: float | None,
        drift_psi: float | None,
        drift_status: str,
        imbalance_ratio: float | None,
        leakage_passed: bool,
        metrics: dict[str, Any],
        fp_fn_analysis: dict[str, Any],
        drift_details: dict[str, Any],
    ) -> ModelEvaluationReportRecord:
        """Persist a Phase 9.1 comprehensive ML evaluation & drift report."""
        with self.session_scope() as session:
            rec = ModelEvaluationReportRecord(
                model_id=model_id,
                dataset_import_id=dataset_import_id,
                model_name=model_name,
                model_version=model_version,
                dataset_name=dataset_name,
                sample_count=sample_count,
                decision_threshold=decision_threshold,
                calibrated_used=calibrated_used,
                calibration_method=calibration_method,
                accuracy=accuracy,
                precision_weighted=precision_weighted,
                recall_weighted=recall_weighted,
                f1_weighted=f1_weighted,
                f1_macro=f1_macro,
                roc_auc=roc_auc,
                pr_auc=pr_auc,
                brier_score=brier_score,
                ece_score=ece_score,
                drift_psi=drift_psi,
                drift_status=drift_status,
                imbalance_ratio=imbalance_ratio,
                leakage_passed=leakage_passed,
                metrics_json=json.dumps(metrics, default=str),
                fp_fn_analysis_json=json.dumps(fp_fn_analysis, default=str),
                drift_details_json=json.dumps(drift_details, default=str),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def list_model_evaluation_reports(
        self, *, model_id: int | None = None, limit: int = 50
    ) -> list[ModelEvaluationReportRecord]:
        with self.session_scope() as session:
            stmt = select(ModelEvaluationReportRecord)
            if model_id is not None:
                stmt = stmt.where(ModelEvaluationReportRecord.model_id == model_id)
            stmt = stmt.order_by(ModelEvaluationReportRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def update_model_governance(
        self,
        model_id: int,
        *,
        promotion_stage: str | None = None,
        custom_threshold: float | None = None,
        is_calibrated: bool | None = None,
        calibration_method: str | None = None,
    ) -> TrainedModel | None:
        """Update analyst-controlled promotion stage, calibration metadata, or custom threshold."""
        with self.session_scope() as session:
            model = session.get(TrainedModel, model_id)
            if model is None:
                return None
            if promotion_stage is not None:
                if promotion_stage == "production":
                    prev_prod = session.scalars(
                        select(TrainedModel).where(
                            TrainedModel.model_type == model.model_type,
                            TrainedModel.promotion_stage == "production",
                            TrainedModel.id != model.id,
                        )
                    ).all()
                    for row in prev_prod:
                        row.promotion_stage = "archived"
                model.promotion_stage = promotion_stage
            if custom_threshold is not None:
                model.custom_threshold = custom_threshold
            if is_calibrated is not None:
                model.is_calibrated = is_calibrated
            if calibration_method is not None:
                model.calibration_method = calibration_method
            session.flush()
            session.refresh(model)
            return model

    def record_detection_feedback(
        self,
        *,
        prediction_id: int,
        flow_id: int,
        model_id: int,
        verdict: str,
        analyst_name: str = "Local Analyst",
        notes: str = "",
    ) -> DetectionFeedbackRecord:
        with self.session_scope() as session:
            rec = DetectionFeedbackRecord(
                prediction_id=prediction_id,
                flow_id=flow_id,
                model_id=model_id,
                verdict=verdict,
                analyst_name=redact_sensitive_text(analyst_name),
                notes=redact_sensitive_text(notes),
            )
            session.add(rec)
            session.flush()
            session.refresh(rec)
            return rec

    def list_detection_feedback(
        self, *, prediction_id: int | None = None, model_id: int | None = None, limit: int = 100
    ) -> list[DetectionFeedbackRecord]:
        with self.session_scope() as session:
            stmt = select(DetectionFeedbackRecord)
            if prediction_id is not None:
                stmt = stmt.where(DetectionFeedbackRecord.prediction_id == prediction_id)
            if model_id is not None:
                stmt = stmt.where(DetectionFeedbackRecord.model_id == model_id)
            stmt = stmt.order_by(DetectionFeedbackRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def get_detection_feedback_summary(self, *, model_id: int | None = None) -> dict[str, int]:
        with self.session_scope() as session:
            stmt = select(DetectionFeedbackRecord.verdict, func.count(DetectionFeedbackRecord.id))
            if model_id is not None:
                stmt = stmt.where(DetectionFeedbackRecord.model_id == model_id)
            rows = session.execute(stmt.group_by(DetectionFeedbackRecord.verdict)).all()
            return {str(v): int(c or 0) for v, c in rows}

    def upsert_threat_intel_feed(
        self,
        *,
        feed_key: str,
        feed_name: str,
        source_url: str,
        license_terms: str,
        ioc_types: list[str],
        enabled: bool = True,
        opt_in_required: bool = True,
        cache_ttl_sec: int = 86_400,
        last_status: str | None = None,
        last_fetch_at: datetime | None = None,
        error_message: str | None = None,
        ioc_count: int | None = None,
        feed_sha256: str | None = None,
    ) -> ThreatIntelFeedRecord:
        with self.session_scope() as session:
            rec = session.scalar(
                select(ThreatIntelFeedRecord).where(ThreatIntelFeedRecord.feed_key == feed_key)
            )
            if rec is None:
                rec = ThreatIntelFeedRecord(
                    feed_key=feed_key,
                    feed_name=feed_name,
                    source_url=source_url,
                    license_terms=license_terms,
                    ioc_types_json=json.dumps(ioc_types),
                    enabled=enabled,
                    opt_in_required=opt_in_required,
                    cache_ttl_sec=cache_ttl_sec,
                    last_status=last_status or "offline_ready",
                    last_fetch_at=last_fetch_at,
                    error_message=error_message,
                    ioc_count=ioc_count or 0,
                    feed_sha256=feed_sha256 or "",
                )
                session.add(rec)
            else:
                rec.feed_name = feed_name
                rec.source_url = source_url
                rec.license_terms = license_terms
                rec.ioc_types_json = json.dumps(ioc_types)
                rec.cache_ttl_sec = cache_ttl_sec
                if last_status is not None:
                    rec.last_status = last_status
                if last_fetch_at is not None:
                    rec.last_fetch_at = last_fetch_at
                if error_message is not None:
                    rec.error_message = redact_sensitive_text(error_message)
                elif last_status == "ok":
                    rec.error_message = None
                if ioc_count is not None:
                    rec.ioc_count = ioc_count
                if feed_sha256 is not None:
                    rec.feed_sha256 = feed_sha256
            session.flush()
            session.refresh(rec)
            return rec

    def set_threat_intel_feed_enabled(self, feed_key: str, enabled: bool) -> None:
        with self.session_scope() as session:
            rec = session.scalar(
                select(ThreatIntelFeedRecord).where(ThreatIntelFeedRecord.feed_key == feed_key)
            )
            if rec is not None:
                rec.enabled = bool(enabled)

    def list_threat_intel_feeds(self) -> list[ThreatIntelFeedRecord]:
        with self.session_scope() as session:
            return list(
                session.scalars(
                    select(ThreatIntelFeedRecord).order_by(ThreatIntelFeedRecord.feed_key.asc())
                ).all()
            )

    def upsert_threat_intel_iocs(self, items: list[dict[str, Any]]) -> dict[str, int]:
        """Insert or merge deduplicated IOCs preserving provenance, confidence, and expiry."""
        if not items:
            return {"inserted": 0, "updated": 0}
        now = datetime.now(UTC)
        inserted = 0
        updated = 0
        with self.session_scope() as session:
            # Batch lookup existing keys to keep bulk imports fast
            keys = [(str(it["ioc_type"]), str(it["canonical_value"])) for it in items]
            unique_vals = list({v for _t, v in keys})
            existing_map: dict[tuple[str, str], ThreatIntelIOCRecord] = {}
            for chunk_start in range(0, len(unique_vals), 500):
                chunk_vals = unique_vals[chunk_start : chunk_start + 500]
                rows = session.scalars(
                    select(ThreatIntelIOCRecord).where(
                        ThreatIntelIOCRecord.canonical_value.in_(chunk_vals)
                    )
                ).all()
                for r in rows:
                    existing_map[(r.ioc_type, r.canonical_value)] = r

            for item in items:
                k = (str(item["ioc_type"]), str(item["canonical_value"]))
                src = str(item.get("source_feed", "local_json"))
                rec = existing_map.get(k)
                if rec is None:
                    rec = ThreatIntelIOCRecord(
                        ioc_type=k[0],
                        canonical_value=k[1],
                        severity=str(item.get("severity", "medium")).lower(),
                        confidence=float(item.get("confidence", 0.75)),
                        source_feed=src,
                        sources_json=json.dumps(sorted({src})),
                        provenance_url=str(item.get("provenance_url", "")),
                        description=redact_sensitive_text(str(item.get("description", ""))),
                        tags_json=json.dumps(list(item.get("tags", [])), default=str),
                        metadata_json=json.dumps(
                            redact_nested_value(dict(item.get("metadata", {}))), default=str
                        ),
                        first_seen_at=now,
                        last_seen_at=now,
                        expires_at=item.get("expires_at"),
                        is_active=True,
                    )
                    session.add(rec)
                    existing_map[k] = rec
                    inserted += 1
                else:
                    try:
                        sources = set(json.loads(rec.sources_json or "[]"))
                    except json.JSONDecodeError:
                        sources = set()
                    sources.add(src)
                    rec.sources_json = json.dumps(sorted(sources))
                    rec.source_feed = src
                    rec.confidence = max(float(rec.confidence), float(item.get("confidence", 0.75)))
                    if item.get("description"):
                        rec.description = redact_sensitive_text(str(item["description"]))
                    rec.last_seen_at = now
                    if item.get("expires_at") is not None:
                        rec.expires_at = item["expires_at"]
                    rec.is_active = True
                    updated += 1
        return {"inserted": inserted, "updated": updated}

    def search_threat_intel_iocs(
        self,
        *,
        query: str = "",
        ioc_type: str = "ALL",
        source_feed: str = "ALL",
        include_expired: bool = False,
        limit: int = 250,
    ) -> list[ThreatIntelIOCRecord]:
        now = datetime.now(UTC)
        with self.session_scope() as session:
            stmt = select(ThreatIntelIOCRecord)
            if not include_expired:
                stmt = stmt.where(
                    ThreatIntelIOCRecord.is_active.is_(True),
                    (ThreatIntelIOCRecord.expires_at.is_(None))
                    | (ThreatIntelIOCRecord.expires_at > now),
                )
            if ioc_type and ioc_type != "ALL":
                stmt = stmt.where(ThreatIntelIOCRecord.ioc_type == ioc_type.lower())
            if source_feed and source_feed != "ALL":
                stmt = stmt.where(ThreatIntelIOCRecord.source_feed == source_feed)
            q = (query or "").strip().lower()
            if q:
                like_q = f"%{q}%"
                stmt = stmt.where(
                    ThreatIntelIOCRecord.canonical_value.ilike(like_q)
                    | ThreatIntelIOCRecord.description.ilike(like_q)
                    | ThreatIntelIOCRecord.tags_json.ilike(like_q)
                )
            stmt = stmt.order_by(ThreatIntelIOCRecord.last_seen_at.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def match_cached_iocs_bulk(self, values: list[str]) -> list[ThreatIntelIOCRecord]:
        """Match canonical IOCs offline against non-expired SQLite cache."""
        clean_vals = sorted({str(v).strip().lower() for v in values if str(v).strip()})
        if not clean_vals:
            return []
        now = datetime.now(UTC)
        matches: list[ThreatIntelIOCRecord] = []
        with self.session_scope() as session:
            for start in range(0, len(clean_vals), 400):
                chunk = clean_vals[start : start + 400]
                rows = session.scalars(
                    select(ThreatIntelIOCRecord).where(
                        ThreatIntelIOCRecord.canonical_value.in_(chunk),
                        ThreatIntelIOCRecord.is_active.is_(True),
                        (ThreatIntelIOCRecord.expires_at.is_(None))
                        | (ThreatIntelIOCRecord.expires_at > now),
                    )
                ).all()
                matches.extend(rows)
        return matches

    def count_active_cached_iocs(self) -> int:
        now = datetime.now(UTC)
        with self.session_scope() as session:
            return int(
                session.scalar(
                    select(func.count(ThreatIntelIOCRecord.id)).where(
                        ThreatIntelIOCRecord.is_active.is_(True),
                        (ThreatIntelIOCRecord.expires_at.is_(None))
                        | (ThreatIntelIOCRecord.expires_at > now),
                    )
                )
                or 0
            )

    def purge_expired_iocs(self) -> int:
        now = datetime.now(UTC)
        with self.session_scope() as session:
            rows = session.scalars(
                select(ThreatIntelIOCRecord).where(
                    ThreatIntelIOCRecord.expires_at.is_not(None),
                    ThreatIntelIOCRecord.expires_at <= now,
                    ThreatIntelIOCRecord.is_active.is_(True),
                )
            ).all()
            for r in rows:
                r.is_active = False
            return len(rows)

    def save_correlation_run(
        self,
        *,
        title: str,
        window_sec: int,
        rules_applied: list[str],
        events_scanned: int,
        clusters: list[dict[str, Any]],
        timeline: list[dict[str, Any]],
        summary: str,
    ) -> CorrelationRunRecord:
        """Persist a Phase 9.3 correlation run and its deduplicated CorrelationLink rows."""
        with self.session_scope() as session:
            run = CorrelationRunRecord(
                title=redact_sensitive_text(title),
                window_sec=window_sec,
                rules_applied_json=json.dumps(rules_applied),
                events_scanned=events_scanned,
                clusters_found=len(clusters),
                timeline_count=len(timeline),
                summary=redact_sensitive_text(summary),
                clusters_json=json.dumps(redact_nested_value(clusters), default=str),
                timeline_json=json.dumps(redact_nested_value(timeline), default=str),
            )
            session.add(run)
            session.flush()
            for cl in clusters:
                session.add(
                    CorrelationLinkRecord(
                        correlation_run_id=run.id,
                        cluster_uid=str(cl.get("cluster_uid", "")),
                        rule_id=str(cl.get("rule_id", "")),
                        rule_name=str(cl.get("rule_name", "")),
                        title=redact_sensitive_text(str(cl.get("title", ""))),
                        confidence=float(cl.get("correlation_confidence", 0.5)),
                        severity=str(cl.get("severity", "medium")),
                        primary_indicator=str(cl.get("primary_indicator", ""))[:255],
                        source_types_json=json.dumps(cl.get("source_types", [])),
                        evidence_refs_json=json.dumps(cl.get("evidence_refs", []), default=str),
                        explanation=redact_sensitive_text(str(cl.get("explanation", ""))),
                        causal_disclaimer=str(cl.get("causal_disclaimer", "")),
                    )
                )
            session.flush()
            session.refresh(run)
            return run

    def list_correlation_runs(self, limit: int = 25) -> list[CorrelationRunRecord]:
        with self.session_scope() as session:
            return list(
                session.scalars(
                    select(CorrelationRunRecord)
                    .order_by(CorrelationRunRecord.id.desc())
                    .limit(limit)
                ).all()
            )

    def get_correlation_run(self, run_id: int) -> CorrelationRunRecord | None:
        with self.session_scope() as session:
            return session.get(CorrelationRunRecord, run_id)

    def list_correlation_links(
        self, *, correlation_run_id: int | None = None, limit: int = 100
    ) -> list[CorrelationLinkRecord]:
        with self.session_scope() as session:
            stmt = select(CorrelationLinkRecord)
            if correlation_run_id is not None:
                stmt = stmt.where(CorrelationLinkRecord.correlation_run_id == correlation_run_id)
            stmt = stmt.order_by(CorrelationLinkRecord.id.desc()).limit(limit)
            return list(session.scalars(stmt).all())

    def dispose(self) -> None:
        """Checkpoint WAL cleanly and release all pooled database connections."""
        try:
            with self._engine.connect() as conn:
                conn.exec_driver_sql("PRAGMA wal_checkpoint(PASSIVE)")
        except SQLAlchemyError:
            pass
        self._engine.dispose()
