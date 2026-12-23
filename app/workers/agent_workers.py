"""Qt background worker for running individual Phase 4 security agents off the UI thread."""

from __future__ import annotations

from PySide6.QtCore import Slot

from app.agents.schemas import AgentInput
from app.config.logging_config import get_logger
from app.core.exceptions import WorkerCancelledError
from app.services.agent_service import AgentService
from app.services.correlation_service import CorrelationService
from app.services.threat_intel_service import ThreatIntelService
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


class ThreatIntelEnrichmentWorker(BaseIngestionWorker):
    """Runs Threat Intelligence IOC enrichment off the GUI thread cleanly."""

    def __init__(
        self,
        intel_service: ThreatIntelService,
        indicators: list[str],
        *,
        enable_external: bool = False,
        external_url: str = "",
        feed_file: str = "local_indicators.json",
    ) -> None:
        super().__init__()
        self._intel_service = intel_service
        self._indicators = indicators
        self._enable_external = enable_external
        self._external_url = external_url
        self._feed_file = feed_file

    @Slot()
    def run(self) -> None:
        try:
            payload = self._intel_service.enrich_indicators(
                self._indicators,
                enable_external=self._enable_external,
                external_url=self._external_url,
                feed_file=self._feed_file,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(payload)
        except WorkerCancelledError as exc:
            logger.info("ThreatIntelEnrichmentWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("ThreatIntelEnrichmentWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class FeedUpdateWorker(BaseIngestionWorker):
    """Downloads and indexes opted-in public Threat Intel feeds cleanly off GUI thread."""

    def __init__(
        self,
        intel_service: ThreatIntelService,
        feed_key: str,
        *,
        opt_in_external: bool = True,
    ) -> None:
        super().__init__()
        self._intel_service = intel_service
        self._feed_key = feed_key
        self._opt_in_external = opt_in_external

    @Slot()
    def run(self) -> None:
        try:
            res = self._intel_service.update_public_feed(
                self._feed_key,
                opt_in_external=self._opt_in_external,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(res)
        except WorkerCancelledError as exc:
            logger.info("FeedUpdateWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("FeedUpdateWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class CorrelationWorker(BaseIngestionWorker):
    """Runs Phase 9.3 cross-source correlation cleanly off the Qt thread."""

    def __init__(
        self,
        correlation_service: CorrelationService,
        *,
        title: str = "Cross-Source Security Correlation",
        window_sec: int = 300,
        enabled_rule_ids: list[str] | None = None,
        flow_limit: int = 300,
    ) -> None:
        super().__init__()
        self._correlation_service = correlation_service
        self._title = title
        self._window_sec = window_sec
        self._enabled_rule_ids = enabled_rule_ids
        self._flow_limit = flow_limit

    @Slot()
    def run(self) -> None:
        try:
            res = self._correlation_service.run_correlation(
                title=self._title,
                window_sec=self._window_sec,
                enabled_rule_ids=self._enabled_rule_ids,
                flow_limit=self._flow_limit,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(res)
        except WorkerCancelledError as exc:
            logger.info("CorrelationWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("CorrelationWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
