"""Qt background worker for running individual Phase 4 security agents off the UI thread."""

from __future__ import annotations

from PySide6.QtCore import Slot

from app.agents.schemas import AgentInput
from app.config.logging_config import get_logger
from app.core.exceptions import WorkerCancelledError
from app.services.agent_service import AgentService
from app.workers.ingestion_workers import BaseIngestionWorker

logger = get_logger("workers.agent")


class AgentExecutionWorker(BaseIngestionWorker):
    """Executes an individual defensive AI agent in a background QThread."""

    def __init__(
        self,
        agent_service: AgentService,
        agent_input: AgentInput,
    ) -> None:
        super().__init__()
        self._agent_service = agent_service
        self._agent_input = agent_input

    @Slot()
    def run(self) -> None:
        """Execute the configured agent and emit lifecycle signals."""
        try:
            payload = self._agent_service.run_agent(
                self._agent_input,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(payload)
        except WorkerCancelledError as exc:
            logger.info("AgentExecutionWorker cancelled (%s): %s", self._agent_input.agent_id, exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("AgentExecutionWorker failed (%s): %s", self._agent_input.agent_id, exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
