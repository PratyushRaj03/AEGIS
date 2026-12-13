"""Qt QThread worker running LangGraph multi-agent investigations off the GUI thread."""

from __future__ import annotations

from PySide6.QtCore import Slot

from app.config.logging_config import get_logger
from app.core.exceptions import WorkerCancelledError
from app.orchestration.schemas import InvestigationRequest
from app.services.orchestration_service import OrchestrationService
from app.workers.ingestion_workers import BaseIngestionWorker

logger = get_logger("workers.orchestration")


class OrchestrationWorker(BaseIngestionWorker):
    """Runs an orchestrated LangGraph investigation in a background QThread."""

    def __init__(
        self,
        orchestration_service: OrchestrationService,
        request: InvestigationRequest,
    ) -> None:
        super().__init__()
        self._service = orchestration_service
        self._request = request

    @Slot()
    def run(self) -> None:
        """Execute coordinated graph workflow and emit Qt lifecycle signals."""
        try:
            payload = self._service.run_investigation(
                self._request,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(payload)
        except WorkerCancelledError as exc:
            logger.info("OrchestrationWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("OrchestrationWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
