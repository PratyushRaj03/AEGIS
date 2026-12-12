"""Qt QThread workers for non-blocking ML training and network-flow inference."""

from __future__ import annotations

from PySide6.QtCore import Slot

from app.config.logging_config import get_logger
from app.core.exceptions import WorkerCancelledError
from app.ml.trainer import TrainingConfig
from app.services.ml_service import MLService
from app.workers.ingestion_workers import BaseIngestionWorker

logger = get_logger("workers.ml")


class MLTrainingWorker(BaseIngestionWorker):
    """Runs ML preprocessing, splitting, training, and evaluation on a background thread."""

    def __init__(
        self,
        ml_service: MLService,
        import_id: int,
        config: TrainingConfig,
    ) -> None:
        super().__init__()
        self._ml_service = ml_service
        self._import_id = import_id
        self._config = config

    @Slot()
    def run(self) -> None:
        """Execute ML training pipeline and emit Qt lifecycle signals."""
        try:
            summary = self._ml_service.train_from_dataset_import(
                self._import_id,
                self._config,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("MLTrainingWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("MLTrainingWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class MLInferenceWorker(BaseIngestionWorker):
    """Runs batch flow evaluation against a validated trained model off the GUI thread."""

    def __init__(
        self,
        ml_service: MLService,
        model_id: int,
        flow_ids: list[int] | None = None,
    ) -> None:
        super().__init__()
        self._ml_service = ml_service
        self._model_id = model_id
        self._flow_ids = flow_ids

    @Slot()
    def run(self) -> None:
        """Execute batch inference and emit Qt lifecycle signals."""
        try:
            summary = self._ml_service.evaluate_network_flows(
                self._model_id,
                flow_ids=self._flow_ids,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("MLInferenceWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("MLInferenceWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
