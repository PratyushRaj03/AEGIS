"""Service coordinating LangGraph multi-agent investigations and SQLite persistence."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from threading import Event, Lock
from typing import Any
from uuid import uuid4

from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.config.settings import AppSettings
from app.core.exceptions import (
    InvestigationTimeoutError,
    OrchestrationError,
    WorkerCancelledError,
)
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.database.models.investigation import InvestigationRecord
from app.orchestration.graph import InvestigationOrchestrator
from app.orchestration.schemas import ConsolidatedInvestigationResult, InvestigationRequest
from app.services.agent_service import AgentService
from app.services.ml_service import MLService

logger = get_logger("services.orchestration")


class OrchestrationService:
    """Manages LangGraph investigation lifecycles, concurrency locks, and persistence."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        database: DatabaseManager,
        agent_service: AgentService,
        ml_service: MLService,
        log_file: Path,
        correlation_service: Any | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._agent_service = agent_service
        self._ml_service = ml_service
        self._log_file = Path(log_file)
        self._orchestrator = InvestigationOrchestrator(
            agent_service=agent_service,
            database=database,
            ml_service=ml_service,
            log_file=self._log_file,
            correlation_service=correlation_service,
        )
        self._active_lock = Lock()
        self._is_running = False

    @classmethod
    def _redact(cls, value: Any) -> Any:
        return redact_nested_value(value)

    def list_investigations(self, limit: int = 50) -> list[InvestigationRecord]:
        """Return persisted coordinated investigations newest first."""
        return self._database.list_investigations(limit=limit)

    def get_investigation(self, investigation_id: int) -> InvestigationRecord | None:
        """Fetch a persisted InvestigationRecord by ID."""
        return self._database.get_investigation(investigation_id)

    def inspect_context_readiness(
        self, request: InvestigationRequest | None = None
    ) -> dict[str, Any]:
        """Return real local telemetry/ML/log/TI counts prior to launching a graph."""
        req = request or InvestigationRequest()
        return self._orchestrator.inspect_available_context(req)

    def run_investigation(
        self,
        request: InvestigationRequest,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Run a bounded LangGraph multi-agent investigation with full SQLite auditability."""
        with self._active_lock:
            if self._is_running:
                raise OrchestrationError(
                    "An orchestrated investigation is already running; wait or cancel it first."
                )
            self._is_running = True

        try:
            return self._execute_investigation(
                request,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
        finally:
            with self._active_lock:
                self._is_running = False

    def _execute_investigation(
        self,
        request: InvestigationRequest,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        inv_uid = f"inv_{uuid4().hex[:12]}"
        safe_req = self._redact(request.model_dump())
        ctx_snapshot = self._orchestrator.inspect_available_context(request)

        job = self._database.create_processing_job(
            job_type="orchestrated_investigation",
            target_name=request.title,
            source_path=inv_uid,
        )
        inv_rec = self._database.create_investigation(
            investigation_uid=inv_uid,
            job_id=job.id,
            title=redact_sensitive_text(request.title),
            request_type=request.request_type,
            trigger_source=request.trigger_source,
            focus_indicator=redact_sensitive_text(request.focus_indicator),
            max_steps=request.max_steps,
            request_payload=safe_req,
            available_context=ctx_snapshot,
        )

        def _report(pct: int, msg: str) -> None:
            self._database.update_processing_job(job.id, progress_pct=pct)
            if progress_callback is not None:
                progress_callback(pct, msg)

        partial_sink: dict[str, Any] = {}
        try:
            result: ConsolidatedInvestigationResult = self._orchestrator.run(
                request,
                investigation_uid=inv_uid,
                progress_callback=_report,
                cancel_event=cancel_event,
                partial_state_sink=partial_sink,
            )
            self._database.complete_investigation(
                inv_rec.id,
                status=result.status,
                steps_executed=result.steps_executed,
                execution_sequence=self._redact(
                    [s.model_dump() for s in result.execution_sequence]
                ),
                supervisor_decisions=self._redact(
                    [d.model_dump() for d in result.supervisor_decisions]
                ),
                agent_results=self._redact(result.agent_results),
                evidence_refs=self._redact(result.evidence_refs),
                correlated_findings=self._redact(result.correlated_findings),
                recommendations=self._redact(result.recommendations),
                missing_evidence=self._redact(result.missing_evidence),
                consolidated_summary=redact_sensitive_text(result.consolidated_summary),
                model_id=result.model_id,
                model_name=result.model_name,
                model_version=result.model_version,
                evaluated_flow_count=result.evaluated_flow_count,
                suspicious_flow_count=result.suspicious_flow_count,
                prediction_summary=self._redact(result.prediction_summary),
                epistemic_sections=self._redact(result.epistemic_sections),
                correlated_entities=self._redact(result.correlated_entities),
                confidence_assessment=self._redact(result.confidence_assessment),
                llm_used=result.llm_used,
                llm_model=result.llm_model,
                warnings=self._redact(result.warnings),
                error_message=(
                    redact_sensitive_text(result.error_message)
                    if result.error_message is not None
                    else None
                ),
                duration_sec=result.duration_sec,
            )
            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=len(result.correlated_findings),
                items_total=len(result.evidence_refs),
                completed=True,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.orchestration",
                title=f"Investigation Completed: {result.investigation_uid}",
                detail=(
                    f"type={result.request_type} | steps={result.steps_executed} | "
                    f"findings={len(result.correlated_findings)} | "
                    f"recommendations={len(result.recommendations)}"
                ),
                is_demo=False,
            )
            return {
                "investigation_id": inv_rec.id,
                "investigation_uid": inv_uid,
                "job_id": job.id,
                "result": result.model_dump(),
            }
        except WorkerCancelledError as exc:
            safe_err = redact_sensitive_text(str(exc))
            sel_m = partial_sink.get("selected_model") or {}
            built_partial = self._orchestrator.build_epistemic_and_confidence(partial_sink)
            run_best_effort(
                logger,
                "complete_investigation(cancelled)",
                self._database.complete_investigation,
                inv_rec.id,
                status="cancelled",
                steps_executed=int(partial_sink.get("step_count", 0)),
                execution_sequence=self._redact(partial_sink.get("execution_sequence") or []),
                supervisor_decisions=self._redact(partial_sink.get("supervisor_decisions") or []),
                agent_results=self._redact(partial_sink.get("agent_results") or {}),
                evidence_refs=self._redact(partial_sink.get("evidence_refs") or []),
                correlated_findings=self._redact(built_partial["consolidated_findings"]),
                recommendations=self._redact(partial_sink.get("recommendations") or []),
                missing_evidence=self._redact(partial_sink.get("missing_evidence") or []),
                consolidated_summary=(
                    f"Investigation cancelled by analyst after "
                    f"{int(partial_sink.get('step_count', 0))} step(s)."
                ),
                model_id=sel_m.get("model_id"),
                model_name=sel_m.get("model_name"),
                model_version=sel_m.get("model_version"),
                evaluated_flow_count=built_partial["evaluated_flow_count"],
                suspicious_flow_count=built_partial["suspicious_flow_count"],
                prediction_summary=self._redact(built_partial["prediction_summary"]),
                epistemic_sections=self._redact(built_partial["epistemic_sections"]),
                correlated_entities=self._redact(partial_sink.get("correlated_entities") or []),
                confidence_assessment=self._redact(built_partial["confidence_assessment"]),
                error_message=safe_err,
            )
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
                "record_system_event(inv_cancelled)",
                self._database.record_system_event,
                level="WARNING",
                source="services.orchestration",
                title=f"Investigation Cancelled: {inv_uid}",
                detail=safe_err,
                is_demo=False,
            )
            raise
        except InvestigationTimeoutError as exc:
            msg = redact_sensitive_text(str(exc))
            sel_m = partial_sink.get("selected_model") or {}
            built_partial = self._orchestrator.build_epistemic_and_confidence(partial_sink)
            run_best_effort(
                logger,
                "complete_investigation(timed_out)",
                self._database.complete_investigation,
                inv_rec.id,
                status="timed_out",
                steps_executed=int(partial_sink.get("step_count", 0)),
                execution_sequence=self._redact(partial_sink.get("execution_sequence") or []),
                supervisor_decisions=self._redact(partial_sink.get("supervisor_decisions") or []),
                agent_results=self._redact(partial_sink.get("agent_results") or {}),
                evidence_refs=self._redact(partial_sink.get("evidence_refs") or []),
                correlated_findings=self._redact(built_partial["consolidated_findings"]),
                recommendations=self._redact(partial_sink.get("recommendations") or []),
                missing_evidence=self._redact(partial_sink.get("missing_evidence") or []),
                consolidated_summary=f"Investigation stopped cleanly on timeout: {msg}",
                model_id=sel_m.get("model_id"),
                model_name=sel_m.get("model_name"),
                model_version=sel_m.get("model_version"),
                evaluated_flow_count=built_partial["evaluated_flow_count"],
                suspicious_flow_count=built_partial["suspicious_flow_count"],
                prediction_summary=self._redact(built_partial["prediction_summary"]),
                epistemic_sections=self._redact(built_partial["epistemic_sections"]),
                correlated_entities=self._redact(partial_sink.get("correlated_entities") or []),
                confidence_assessment=self._redact(built_partial["confidence_assessment"]),
                error_message=msg,
            )
            run_best_effort(
                logger,
                "update_processing_job(timed_out)",
                self._database.update_processing_job,
                job.id,
                status="failed",
                error_message=msg,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(inv_timed_out)",
                self._database.record_system_event,
                level="WARNING",
                source="services.orchestration",
                title=f"Investigation Timed Out: {inv_uid}",
                detail=msg,
                is_demo=False,
            )
            raise
        except Exception as exc:
            msg = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "complete_investigation(failed)",
                self._database.complete_investigation,
                inv_rec.id,
                status="failed",
                consolidated_summary="Investigation failed prior to completion.",
                error_message=msg,
            )
            run_best_effort(
                logger,
                "update_processing_job(failed)",
                self._database.update_processing_job,
                job.id,
                status="failed",
                error_message=msg,
                completed=True,
            )
            run_best_effort(
                logger,
                "record_system_event(inv_failed)",
                self._database.record_system_event,
                level="ERROR",
                source="services.orchestration",
                title=f"Investigation Failed: {inv_uid}",
                detail=msg,
                is_demo=False,
            )
            logger.error("Investigation %s failed: %s", inv_uid, msg)
            if isinstance(exc, OrchestrationError):
                raise
            raise OrchestrationError(msg) from exc
