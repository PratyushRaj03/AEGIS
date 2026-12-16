"""Service coordinating secure PDF/JSON incident report generation, integrity, and history."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from pathlib import Path
from threading import Event, Lock
from typing import Any

from app.config.logging_config import get_logger, redact_sensitive_text
from app.config.settings import AppSettings
from app.core.exceptions import ReportGenerationError, WorkerCancelledError
from app.core.paths import AppPaths, ensure_within_directory, sanitize_filename_stem
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.reports.json_renderer import render_json_report
from app.reports.pdf_renderer import render_pdf_report
from app.reports.report_builder import build_incident_report_payload
from app.services.incident_service import IncidentService

logger = get_logger("services.report")


class ReportService:
    """Generates SHA-256 verified PDF/JSON incident reports safely within paths.reports_dir."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        paths: AppPaths,
        database: DatabaseManager,
        incident_service: IncidentService,
    ) -> None:
        self._settings = settings
        self._paths = paths
        self._database = database
        self._incident_service = incident_service
        self._active_lock = Lock()
        self._active_exports: set[tuple[int, str]] = set()

    def validate_export_destination(
        self,
        *,
        incident_uid: str,
        report_uid: str,
        report_format: str,
        custom_filename: str | None = None,
    ) -> Path:
        """Build and validate a containment-safe export path inside paths.reports_dir."""
        fmt = report_format.strip().upper()
        if fmt not in {"PDF", "JSON"}:
            raise ReportGenerationError(f"Unsupported report format '{report_format}'.")

        ext = ".pdf" if fmt == "PDF" else ".json"
        if custom_filename is not None and custom_filename.strip():
            raw = custom_filename.strip()
            if any(sep in raw for sep in ("/", "\\", "..", ":")):
                raise ReportGenerationError(
                    "Security policy blocked path separators or traversal segments in filename."
                )
            stem = raw[:-len(ext)] if raw.lower().endswith(ext) else raw
            safe_stem = sanitize_filename_stem(stem, fallback=incident_uid)
            candidate_name = f"{safe_stem}_{report_uid}{ext}"
        else:
            candidate_name = f"AEGIS_{sanitize_filename_stem(incident_uid)}_{report_uid}{ext}"

        candidate = self._paths.reports_dir / candidate_name
        try:
            resolved = ensure_within_directory(
                candidate, self._paths.reports_dir, label="report export destination"
            )
        except ValueError as exc:
            raise ReportGenerationError(str(exc)) from exc
        if resolved.exists():
            raise ReportGenerationError(
                f"Refusing to overwrite existing report file '{resolved.name}'."
            )
        return resolved

    @staticmethod
    def verify_report_file_sha256(
        file_path: str | Path,
        expected_sha256: str,
        *,
        allowed_dir: Path | None = None,
    ) -> bool:
        """Verify on-disk report artifact containment and streaming SHA-256 checksum."""
        try:
            path = (
                ensure_within_directory(file_path, allowed_dir, label="report verification")
                if allowed_dir is not None
                else Path(file_path).expanduser().resolve()
            )
        except ValueError:
            return False
        if not path.exists() or not path.is_file() or not expected_sha256:
            return False
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            while chunk := handle.read(65_536):
                digest.update(chunk)
        return digest.hexdigest() == expected_sha256.strip().lower()

    def export_report(
        self,
        incident_id: int,
        report_format: str,
        *,
        custom_filename: str | None = None,
        force_regenerate: bool = False,
        actor: str = "Local Analyst",
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Assemble, sanitize, and export a PDF or JSON report with SHA-256 verification."""
        fmt = report_format.strip().upper()
        if fmt not in {"PDF", "JSON"}:
            raise ReportGenerationError(f"Unsupported report format '{report_format}'.")

        if cancel_event is not None and cancel_event.is_set():
            raise WorkerCancelledError("Report generation cancelled prior to start.")

        key = (incident_id, fmt)
        with self._active_lock:
            if key in self._active_exports:
                raise ReportGenerationError(
                    f"A {fmt} export for incident #{incident_id} is already in progress."
                )
            self._active_exports.add(key)

        job_id: int | None = None
        report_rec_id: int | None = None
        dest_path: Path | None = None

        try:
            if progress_callback:
                progress_callback(15, f"[Report] Loading incident #{incident_id} bundle...")

            bundle = self._incident_service.get_incident_bundle(incident_id)
            incident = bundle["incident"]

            # Pre-validate custom filename security before assembling or reusing
            if custom_filename is not None and custom_filename.strip():
                self.validate_export_destination(
                    incident_uid=incident.incident_uid,
                    report_uid="precheck",
                    report_format=fmt,
                    custom_filename=custom_filename,
                )

            payload, content_digest = build_incident_report_payload(
                bundle=bundle,
                app_version=self._settings.app_version,
                schema_version=DatabaseManager.SCHEMA_VERSION,
                report_format=fmt,
                report_uid="pending",
            )

            if not force_regenerate:
                existing = self._database.find_matching_report(
                    incident_id=incident_id,
                    report_format=fmt,
                    content_digest=content_digest,
                )
                if existing is not None and self.verify_report_file_sha256(
                    existing.file_path, existing.sha256_hash
                ):
                    if progress_callback:
                        progress_callback(
                            100,
                            f"Reused verified existing {fmt} report ({existing.file_name}).",
                        )
                    return {
                        "report_id": existing.id,
                        "report_uid": existing.report_uid,
                        "incident_id": incident_id,
                        "report_format": fmt,
                        "file_path": existing.file_path,
                        "file_name": existing.file_name,
                        "file_size_bytes": existing.file_size_bytes,
                        "sha256_hash": existing.sha256_hash,
                        "content_digest": existing.content_digest,
                        "duplicate_reused": True,
                    }

            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("Report generation cancelled before writing file.")

            job = self._database.create_processing_job(
                job_type="report_export",
                target_name=f"{incident.incident_uid} ({fmt})",
                source_path=str(incident_id),
            )
            job_id = job.id
            report_rec = self._database.create_incident_report(
                incident_id=incident_id,
                job_id=job.id,
                report_format=fmt,
                content_digest=content_digest,
                metadata={
                    "incident_uid": incident.incident_uid,
                    "aegis_version": self._settings.app_version,
                    "schema_version": DatabaseManager.SCHEMA_VERSION,
                },
            )
            report_rec_id = report_rec.id
            payload["report_metadata"]["report_uid"] = report_rec.report_uid

            dest_path = self.validate_export_destination(
                incident_uid=incident.incident_uid,
                report_uid=report_rec.report_uid,
                report_format=fmt,
                custom_filename=custom_filename,
            )

            if progress_callback:
                progress_callback(60, f"[Report] Rendering {fmt} artifact {dest_path.name}...")
            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("Report generation cancelled before rendering.")

            if fmt == "PDF":
                size_bytes, sha256 = render_pdf_report(payload, dest_path)
            else:
                size_bytes, sha256 = render_json_report(payload, dest_path)

            if cancel_event is not None and cancel_event.is_set():
                dest_path.unlink(missing_ok=True)
                raise WorkerCancelledError("Report generation cancelled after render.")

            self._database.complete_incident_report(
                report_rec.id,
                status="completed",
                file_path=str(dest_path),
                file_name=dest_path.name,
                file_size_bytes=size_bytes,
                sha256_hash=sha256,
                metadata=payload["report_metadata"],
            )
            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=1,
                items_total=1,
                completed=True,
            )
            self._database.add_incident_history(
                incident_id=incident_id,
                event_type="report_exported",
                actor=actor,
                new_value=f"{fmt}: {dest_path.name}",
                detail=f"Exported {fmt} report (sha256={sha256[:16]}...).",
            )
            self._database.record_system_event(
                level="INFO",
                source="services.report",
                title=f"Incident Report Exported ({fmt}): {incident.incident_uid}",
                detail=f"file={dest_path.name} | bytes={size_bytes} | sha256={sha256[:16]}...",
                is_demo=False,
            )
            if progress_callback:
                progress_callback(100, f"Exported {dest_path.name} cleanly.")

            return {
                "report_id": report_rec.id,
                "report_uid": report_rec.report_uid,
                "incident_id": incident_id,
                "report_format": fmt,
                "file_path": str(dest_path),
                "file_name": dest_path.name,
                "file_size_bytes": size_bytes,
                "sha256_hash": sha256,
                "content_digest": content_digest,
                "duplicate_reused": False,
            }
        except WorkerCancelledError as exc:
            safe_err = redact_sensitive_text(str(exc))
            if dest_path is not None and dest_path.exists():
                dest_path.unlink(missing_ok=True)
            if report_rec_id is not None:
                run_best_effort(
                    logger,
                    "complete_incident_report(cancelled)",
                    self._database.complete_incident_report,
                    report_rec_id,
                    status="cancelled",
                    error_message=safe_err,
                )
            if job_id is not None:
                run_best_effort(
                    logger,
                    "update_processing_job(cancelled)",
                    self._database.update_processing_job,
                    job_id,
                    status="cancelled",
                    error_message=safe_err,
                    completed=True,
                )
            raise
        except Exception as exc:
            safe_err = redact_sensitive_text(str(exc))
            if dest_path is not None and dest_path.exists():
                dest_path.unlink(missing_ok=True)
            if report_rec_id is not None:
                run_best_effort(
                    logger,
                    "complete_incident_report(failed)",
                    self._database.complete_incident_report,
                    report_rec_id,
                    status="failed",
                    error_message=safe_err,
                )
            if job_id is not None:
                run_best_effort(
                    logger,
                    "update_processing_job(failed)",
                    self._database.update_processing_job,
                    job.id,
                    status="failed",
                    error_message=safe_err,
                    completed=True,
                )
            logger.error(
                "Report generation failed for incident #%s (%s): %s", incident_id, fmt, safe_err
            )
            if isinstance(exc, ReportGenerationError):
                raise
            raise ReportGenerationError(safe_err) from exc
        finally:
            with self._active_lock:
                self._active_exports.discard(key)
