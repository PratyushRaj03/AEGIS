"""Service coordinating independent Phase 4 defensive AI agents and execution history."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from threading import Event, Lock
from typing import Any

from app.agents.base import BaseSecurityAgent
from app.agents.incident_response_agent import IncidentResponseAgent
from app.agents.investigation_agent import InvestigationAgent
from app.agents.llm_client import OllamaClient, OllamaHealthStatus
from app.agents.log_analysis_agent import LogAnalysisAgent
from app.agents.network_monitoring_agent import NetworkMonitoringAgent
from app.agents.schemas import AgentInput, AgentMetadata, AgentResult
from app.agents.threat_detection_agent import ThreatDetectionAgent
from app.agents.threat_intel_agent import ThreatIntelligenceAgent
from app.config.logging_config import get_logger, redact_nested_value, redact_sensitive_text
from app.config.settings import AppSettings
from app.core.exceptions import AgentError, WorkerCancelledError
from app.core.paths import AppPaths
from app.core.security import run_best_effort
from app.database.database import DatabaseManager
from app.database.models.agent import AgentRunRecord
from app.services.ml_service import MLService

logger = get_logger("services.agent")


class AgentService:
    """Manages individual Phase 4 AI agents, optional Ollama health, and run persistence."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        paths: AppPaths,
        database: DatabaseManager,
        ml_service: MLService,
        log_file: Path,
        llm_client: OllamaClient | None = None,
    ) -> None:
        self._settings = settings
        self._paths = paths
        self._database = database
        self._ml_service = ml_service
        self._log_file = log_file
        self._llm_client = llm_client or OllamaClient(
            base_url=settings.ollama_base_url,
            default_model=settings.ollama_model,
            timeout_sec=settings.ollama_timeout_sec,
        )
        self._agents: dict[str, BaseSecurityAgent] = self._build_agents()
        self._active_lock = Lock()
        self._active_agents: set[str] = set()

    @classmethod
    def _redact_payload(cls, value: Any) -> Any:
        return redact_nested_value(value)

    def _build_agents(self) -> dict[str, BaseSecurityAgent]:
        agents: list[BaseSecurityAgent] = [
            NetworkMonitoringAgent(
                database=self._database,
                llm_client=self._llm_client,
            ),
            ThreatDetectionAgent(
                database=self._database,
                ml_service=self._ml_service,
                llm_client=self._llm_client,
            ),
            LogAnalysisAgent(
                database=self._database,
                log_file=self._log_file,
                llm_client=self._llm_client,
            ),
            ThreatIntelligenceAgent(
                database=self._database,
                threat_intel_dir=self._paths.threat_intel_dir,
                external_enabled=self._settings.threat_intel_external_enabled,
                external_url=self._settings.threat_intel_external_url,
                llm_client=self._llm_client,
            ),
            InvestigationAgent(
                database=self._database,
                llm_client=self._llm_client,
            ),
            IncidentResponseAgent(
                database=self._database,
                llm_client=self._llm_client,
            ),
        ]
        return {agent.metadata.agent_id: agent for agent in agents}

    def list_agents(self) -> list[AgentMetadata]:
        """Return ordered metadata descriptors for all registered Phase 4 agents."""
        return [agent.metadata for agent in self._agents.values()]

    def get_agent_metadata(self, agent_id: str) -> AgentMetadata:
        """Return metadata descriptor for one agent ID."""
        agent = self._agents.get(agent_id)
        if agent is None:
            raise AgentError(f"Unknown agent ID '{agent_id}'.")
        return agent.metadata

    def get_agent(self, agent_id: str) -> BaseSecurityAgent:
        """Return the registered BaseSecurityAgent instance."""
        agent = self._agents.get(agent_id)
        if agent is None:
            raise AgentError(f"Unknown agent ID '{agent_id}'.")
        return agent

    def check_llm_status(self) -> OllamaHealthStatus:
        """Probe optional local Ollama endpoint safely."""
        return self._llm_client.check_health()

    def get_local_intel_feed_path(self) -> Path:
        """Return the local offline Threat Intelligence IOC JSON path."""
        return self._paths.threat_intel_dir / "local_indicators.json"

    def list_runs(self, *, agent_id: str | None = None, limit: int = 50) -> list[AgentRunRecord]:
        """Return persisted agent execution records newest first."""
        return self._database.list_agent_runs(agent_id=agent_id, limit=limit)

    def get_run(self, run_id: int) -> AgentRunRecord | None:
        """Fetch an individual AgentRunRecord by primary key."""
        return self._database.get_agent_run(run_id)

    def run_agent(
        self,
        agent_input: AgentInput,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        """Execute a single agent, persist SQLite trace/job records, and return output."""
        agent = self.get_agent(agent_input.agent_id)
        meta = agent.metadata

        with self._active_lock:
            if meta.agent_id in self._active_agents:
                raise AgentError(
                    f"{meta.name} is already running; wait for completion or cancel the active run."
                )
            self._active_agents.add(meta.agent_id)

        try:
            return self._execute_agent_tracked(
                agent,
                agent_input,
                progress_callback=progress_callback,
                cancel_event=cancel_event,
            )
        finally:
            with self._active_lock:
                self._active_agents.discard(meta.agent_id)

    def _execute_agent_tracked(
        self,
        agent: BaseSecurityAgent,
        agent_input: AgentInput,
        *,
        progress_callback: Callable[[int, str], None] | None = None,
        cancel_event: Event | None = None,
    ) -> dict[str, Any]:
        meta = agent.metadata
        safe_input_payload = self._redact_payload(agent_input.model_dump())

        job = self._database.create_processing_job(
            job_type="agent_run",
            target_name=meta.name,
            source_path=meta.agent_id,
        )
        run_record = self._database.create_agent_run(
            agent_id=meta.agent_id,
            agent_name=meta.name,
            job_id=job.id,
            input_payload=safe_input_payload,
            execution_mode="ollama_hybrid" if agent_input.use_llm else "deterministic_fallback",
            llm_model=agent_input.llm_model,
        )

        def _report(pct: int, msg: str) -> None:
            self._database.update_processing_job(job.id, progress_pct=pct)
            if progress_callback is not None:
                progress_callback(pct, msg)

        try:
            result: AgentResult = agent.run(
                agent_input,
                progress_callback=_report,
                cancel_event=cancel_event,
            )
            self._database.complete_agent_run(
                run_record.id,
                status=result.status,
                execution_mode=result.execution_mode,
                llm_used=result.llm_used,
                llm_model=result.llm_model,
                llm_status_note=result.llm_status_note,
                summary=result.summary,
                findings=[f.model_dump() for f in result.findings],
                evidence=[e.model_dump() for e in result.evidence],
                reasoning_steps=result.reasoning_steps,
                metrics=result.metrics,
                warnings=result.warnings,
                error_message=result.error_message,
                duration_sec=result.duration_sec,
            )
            self._database.update_processing_job(
                job.id,
                status="completed",
                progress_pct=100,
                items_processed=len(result.findings),
                items_total=len(result.evidence),
                completed=True,
            )
            self._database.record_system_event(
                level="INFO",
                source="services.agent",
                title=f"Agent Completed: {meta.name} (#{run_record.id})",
                detail=(
                    f"mode={result.execution_mode} | findings={len(result.findings)} | "
                    f"evidence={len(result.evidence)} | duration={result.duration_sec:.2f}s"
                ),
                is_demo=False,
            )
            return {
                "run_id": run_record.id,
                "job_id": job.id,
                "result": result.model_dump(),
            }
        except WorkerCancelledError as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "complete_agent_run(cancelled)",
                self._database.complete_agent_run,
                run_record.id,
                status="cancelled",
                summary="Execution cancelled by analyst.",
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
                "record_system_event(agent_cancelled)",
                self._database.record_system_event,
                level="WARNING",
                source="services.agent",
                title=f"Agent Cancelled: {meta.name} (#{run_record.id})",
                detail=safe_err,
                is_demo=False,
            )
            raise
        except Exception as exc:
            safe_err = redact_sensitive_text(str(exc))
            run_best_effort(
                logger,
                "complete_agent_run(failed)",
                self._database.complete_agent_run,
                run_record.id,
                status="failed",
                summary=f"{meta.name} failed during execution.",
                error_message=safe_err,
            )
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
                "record_system_event(agent_failed)",
                self._database.record_system_event,
                level="ERROR",
                source="services.agent",
                title=f"Agent Failed: {meta.name} (#{run_record.id})",
                detail=safe_err,
                is_demo=False,
            )
            logger.error("Agent execution failed (%s): %s", meta.agent_id, safe_err)
            if isinstance(exc, AgentError):
                raise
            raise AgentError(safe_err) from exc
