"""Telemetry ingestion, persistence, and flow exploration service."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from threading import Event
from typing import Any

from app.config.logging_config import get_logger, redact_sensitive_text
from app.core.exceptions import TelemetryError, WorkerCancelledError
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.schemas.flow_schema import map_pcap_flow_to_standard
from app.telemetry.pcap_ingestor import PcapIngestor

logger = get_logger("services.telemetry")


class TelemetryService:
    """Coordinates PCAP ingestion, standardized flow mapping, and SQLite persistence."""

    def __init__(self, database: DatabaseManager) -> None:
        self._database = database

    def import_pcap_file(
        self,
        file_path: Path | str,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Ingest a local PCAP/PCAPNG file, map flows, and persist results in SQLite."""
        resolved = Path(file_path).expanduser().resolve()
        job = self._database.create_processing_job(
            job_type="pcap_import",
            target_name=resolved.name,
            source_path=str(resolved),
        )

        def _on_progress(packets_count: int, pct: int) -> None:
            mapped_pct = min(85, max(5, int(pct * 0.85)))
            self._database.update_processing_job(
                job.id,
                progress_pct=mapped_pct,
                items_processed=packets_count,
            )
            if progress_callback is not None:
                progress_callback(mapped_pct, f"Parsed {packets_count:,} packets...")

        try:
            ingestor = PcapIngestor()
            result = ingestor.ingest_file(
                resolved,
                progress_callback=_on_progress,
                cancel_event=cancel_event,
            )

            if cancel_event is not None and cancel_event.is_set():
                raise WorkerCancelledError("PCAP import cancelled before database commit.")

            if progress_callback is not None:
                progress_callback(90, f"Persisting {len(result.flows):,} bidirectional flows...")

            flow_dicts = [flow.to_dict() for flow in result.flows]
            feature_envelopes: list[dict[str, Any]] = []
            for flow_dict in flow_dicts:
                env = map_pcap_flow_to_standard(flow_dict, source_provenance="pcap_import")
                feature_envelopes.append(
                    {
                        "schema_version": env.metadata.schema_version,
                        "source_type": env.metadata.source_type,
                        "raw_features": env.raw_features,
                        "normalized_features": env.normalized_features.model_dump(),
                        "metadata": env.metadata.model_dump(),
                        "ground_truth_label": env.ground_truth_label,
                    }
                )

            bucket_dicts = [b.to_dict() for b in result.telemetry_buckets]
            capture = self._database.save_capture_results(
                job_id=job.id,
                file_name=result.file_name,
                file_path=result.file_path,
                file_format=result.file_format,
                file_size_bytes=result.file_size_bytes,
                sha256_hash=result.sha256_hash,
                source_provenance="pcap_import",
                packets_total=result.packets_total,
                packets_valid=result.packets_valid,
                packets_malformed=result.packets_malformed,
                total_bytes=result.total_bytes,
                flows=flow_dicts,
                feature_envelopes=feature_envelopes,
                telemetry_buckets=bucket_dicts,
            )

            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=result.packets_total,
                items_total=result.packets_total,
                completed=True,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.telemetry",
                title=f"PCAP Imported: {result.file_name}",
                detail=(
                    f"{result.packets_total} packets "
                    f"({result.packets_malformed} malformed/non-IP), "
                    f"{len(result.flows)} bidirectional flows stored."
                ),
                is_demo=False,
            )
            if progress_callback is not None:
                progress_callback(100, "PCAP import complete.")

            return {
                "job_id": job.id,
                "capture_id": capture.id,
                "file_name": result.file_name,
                "file_format": result.file_format,
                "packets_total": result.packets_total,
                "packets_valid": result.packets_valid,
                "packets_malformed": result.packets_malformed,
                "flows_extracted": len(result.flows),
                "total_bytes": result.total_bytes,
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
                "record_system_event(pcap_cancelled)",
                self._database.record_system_event,
                level="WARNING",
                source="services.telemetry",
                title=f"PCAP Import Cancelled: {resolved.name}",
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
                "record_system_event(pcap_failed)",
                self._database.record_system_event,
                level="ERROR",
                source="services.telemetry",
                title=f"PCAP Import Failed: {resolved.name}",
                detail=safe_err,
                is_demo=False,
            )
            logger.error("PCAP import failed for %s: %s", resolved.name, safe_err)
            if isinstance(exc, TelemetryError):
                raise
            raise TelemetryError(safe_err) from exc

    def get_overview(self) -> dict[str, Any]:
        """Return aggregated traffic overview metrics."""
        return self._database.get_network_overview()

    def list_captures(self, limit: int = 25):
        """Return recent capture records."""
        return self._database.list_captures(limit=limit)

    def query_flows(self, *, search_text: str = "", protocol: str = "ALL", limit: int = 500):
        """Return matching persisted flows."""
        return self._database.query_flows(
            search_text=search_text,
            protocol=protocol,
            limit=limit,
        )

    def get_flow_detail(self, flow_id: int):
        """Return a flow and its standardized FlowFeature record."""
        return self._database.get_flow_with_feature(flow_id)

    def get_telemetry_buckets(self, capture_id: int | None = None):
        """Return ordered time-bucketed traffic points."""
        return self._database.get_telemetry_buckets(capture_id=capture_id)

    def get_top_endpoints(self, limit: int = 6):
        """Return top source and destination IP totals."""
        return self._database.get_top_endpoints(limit=limit)

    def list_jobs(self, limit: int = 20):
        """Return recent processing jobs."""
        return self._database.list_processing_jobs(limit=limit)
