"""Cybersecurity dataset import, inspection, normalization, and catalog service."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Any
from uuid import uuid4

from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import DatasetError, WorkerCancelledError
from app.core.paths import AppPaths, ensure_within_directory, sanitize_filename_stem
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.datasets.inspector import DatasetInspector
from app.datasets.normalizer import DatasetNormalizer

logger = get_logger("services.dataset")


class DatasetService:
    """Coordinates CSV import, statistical inspection, normalization, and persistence."""

    def __init__(self, database: DatabaseManager, paths: AppPaths) -> None:
        self._database = database
        self._paths = paths
        self._inspector = DatasetInspector()
        self._normalizer = DatasetNormalizer()

    def import_csv_dataset(
        self,
        file_path: Path | str,
        *,
        dataset_key_hint: str | None = None,
        deduplicate: bool = True,
        copy_to_raw_store: bool = True,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Validate, inspect, normalize, and persist a local CSV dataset."""
        resolved = Path(file_path).expanduser().resolve()
        job = self._database.create_processing_job(
            job_type="csv_import",
            target_name=resolved.name,
            source_path=str(resolved),
        )

        def _on_load_progress(rows_read: int, pct: int) -> None:
            self._database.update_processing_job(
                job.id,
                progress_pct=pct,
                items_processed=rows_read,
            )
            if progress_callback is not None:
                progress_callback(pct, f"Loaded {rows_read:,} CSV rows...")

        try:
            df, report = self._inspector.inspect_csv(
                resolved,
                dataset_key_hint=dataset_key_hint,
                progress_callback=_on_load_progress,
                cancel_event=cancel_event,
            )

            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("CSV dataset import cancelled by user.")

            raw_stored_path = str(resolved)
            if copy_to_raw_store:
                self._paths.raw_datasets_dir.mkdir(parents=True, exist_ok=True)
                safe_stem = sanitize_filename_stem(resolved.stem, fallback="dataset")
                raw_copy = ensure_within_directory(
                    self._paths.raw_datasets_dir / f"{safe_stem}_{uuid4().hex[:8]}.csv",
                    self._paths.raw_datasets_dir,
                    label="raw dataset storage path",
                )
                shutil.copy2(resolved, raw_copy)
                raw_stored_path = str(raw_copy)

            if progress_callback is not None:
                progress_callback(78, "Normalizing features and checking imbalance...")

            norm_result = self._normalizer.normalize(
                df,
                report,
                processed_dir=self._paths.processed_datasets_dir,
                deduplicate=deduplicate,
            )

            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("CSV dataset import cancelled before commit.")

            if progress_callback is not None:
                progress_callback(92, "Persisting dataset inspection & normalized schema...")

            serialized_envelopes = [
                {
                    "schema_version": env.metadata.schema_version,
                    "source_type": env.metadata.source_type,
                    "raw_features": env.raw_features,
                    "normalized_features": env.normalized_features.model_dump(),
                    "metadata": env.metadata.model_dump(),
                    "ground_truth_label": env.ground_truth_label,
                }
                for env in norm_result.feature_envelopes
            ]

            record = self._database.save_dataset_import(
                dataset_key=report.dataset_key,
                job_id=job.id,
                file_name=report.file_name,
                raw_file_path=raw_stored_path,
                processed_file_path=norm_result.processed_file_path,
                file_sha256=report.file_sha256,
                processing_status="normalized",
                total_rows=report.total_rows,
                total_columns=report.total_columns,
                missing_values_count=report.total_missing_values,
                duplicate_rows_count=report.duplicate_rows_count,
                label_column=report.label_column,
                imbalance_ratio=report.imbalance_ratio,
                original_schema=report.cleaned_columns,
                inspection_summary=report.to_summary_dict(),
                normalization_log=norm_result.normalization_log,
                feature_envelopes=serialized_envelopes,
            )

            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=report.total_rows,
                items_total=report.total_rows,
                completed=True,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.dataset",
                title=f"Dataset Imported: {report.file_name} ({report.dataset_key})",
                detail=(
                    f"{report.total_rows} rows, {report.total_columns} cols, "
                    f"{report.total_missing_values} missing, "
                    f"{report.duplicate_rows_count} duplicates."
                ),
                is_demo=False,
            )
            if progress_callback is not None:
                progress_callback(100, "Dataset import and normalization complete.")

            return {
                "job_id": job.id,
                "import_id": record.id,
                "dataset_key": report.dataset_key,
                "file_name": report.file_name,
                "total_rows": report.total_rows,
                "total_columns": report.total_columns,
                "missing_values_count": report.total_missing_values,
                "duplicate_rows_count": report.duplicate_rows_count,
                "imbalance_ratio": report.imbalance_ratio,
                "processed_file_path": norm_result.processed_file_path,
            }

        except WorkerCancelledError as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "update_processing_job(cancelled)",
                self._database.update_processing_job,
                job.id,
                status="cancelled",
                error_message=safe_err,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(dataset_cancelled)",
                self._database.record_system_event,
                level="WARNING",
                source="services.dataset",
                title=f"Dataset Import Cancelled: {resolved.name}",
                detail=safe_err,
                is_demo=False,
            )
            raise
        except Exception as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "update_processing_job(failed)",
                self._database.update_processing_job,
                job.id,
                status="failed",
                error_message=safe_err,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(dataset_failed)",
                self._database.record_system_event,
                level="ERROR",
                source="services.dataset",
                title=f"Dataset Import Failed: {resolved.name}",
                detail=safe_err,
                is_demo=False,
            )
            logger.error("CSV dataset import failed for %s: %s", resolved.name, safe_err)
            if isinstance(exc, DatasetError):
                raise
            raise DatasetError(safe_err) from exc

    def list_catalog(self):
        """Return metadata for supported datasets (CICIDS2017, UNSW-NB15, custom)."""
        return self._database.list_dataset_metadata()

    def list_imports(self, limit: int = 25):
        """Return recent CSV dataset imports."""
        return self._database.list_dataset_imports(limit=limit)
