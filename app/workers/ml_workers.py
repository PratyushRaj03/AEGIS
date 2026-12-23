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


class CrossDatasetEvaluationWorker(BaseIngestionWorker):
    """Runs leakage-free cross-dataset evaluation (with optional binary training) off GUI thread."""

    def __init__(
        self,
        ml_service: MLService,
        *,
        mode: str,
        external_import_id: int,
        source_import_id: int | None = None,
        source_model_id: int | None = None,
        experiment_name: str = "",
        config: TrainingConfig | None = None,
    ) -> None:
        super().__init__()
        self._ml_service = ml_service
        self._mode = mode
        self._external_import_id = external_import_id
        self._source_import_id = source_import_id
        self._source_model_id = source_model_id
        self._experiment_name = experiment_name
        self._config = config

    @Slot()
    def run(self) -> None:
        """Execute cross-dataset experiment on a worker thread cleanly."""
        try:
            if self._mode == "train_and_evaluate":
                assert self._source_import_id is not None
                summary = self._ml_service.run_binary_cross_dataset_experiment(
                    source_import_id=self._source_import_id,
                    external_import_id=self._external_import_id,
                    experiment_name=self._experiment_name,
                    config=self._config,
                    progress_callback=self.progress_changed.emit,
                    cancel_event=self.cancel_event,
                )
            else:
                assert self._source_model_id is not None
                summary = self._ml_service.evaluate_model_across_datasets(
                    source_model_id=self._source_model_id,
                    external_import_id=self._external_import_id,
                    experiment_name=self._experiment_name,
                    progress_callback=self.progress_changed.emit,
                    cancel_event=self.cancel_event,
                )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("CrossDatasetEvaluationWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("CrossDatasetEvaluationWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class GeneralizationAuditWorker(BaseIngestionWorker):
    """Runs Phase 3.5 generalization & split-strategy benchmarks on a background QThread."""

    def __init__(
        self,
        ml_service: MLService,
        *,
        dataset_a_import_id: int,
        dataset_b_import_id: int,
        random_seed: int = 42,
        fast_mode: bool = False,
    ) -> None:
        super().__init__()
        self._ml_service = ml_service
        self._dataset_a_id = dataset_a_import_id
        self._dataset_b_id = dataset_b_import_id
        self._random_seed = random_seed
        self._fast_mode = fast_mode

    @Slot()
    def run(self) -> None:
        """Execute multi-strategy split audit & cross-attack candidate benchmarks cleanly."""
        try:
            summary = self._ml_service.run_generalization_investigation(
                dataset_a_import_id=self._dataset_a_id,
                dataset_b_import_id=self._dataset_b_id,
                random_seed=self._random_seed,
                fast_mode=self._fast_mode,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("GeneralizationAuditWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("GeneralizationAuditWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class ModelBenchmarkWorker(BaseIngestionWorker):
    """Runs Phase 9.1 comprehensive evaluation or multi-model benchmarking off GUI thread."""

    def __init__(
        self,
        ml_service: MLService,
        *,
        dataset_import_id: int,
        model_id: int | None = None,
        custom_threshold: float | None = None,
        apply_platt_calibration: bool = False,
    ) -> None:
        super().__init__()
        self._ml_service = ml_service
        self._dataset_import_id = dataset_import_id
        self._model_id = model_id
        self._custom_threshold = custom_threshold
        self._apply_platt_calibration = apply_platt_calibration

    @Slot()
    def run(self) -> None:
        """Execute single-model deep evaluation or multi-model benchmark suite."""
        try:
            if self._model_id is not None:
                res = self._ml_service.evaluate_model_on_dataset_advanced(
                    model_id=self._model_id,
                    dataset_import_id=self._dataset_import_id,
                    custom_threshold=self._custom_threshold,
                    apply_platt_calibration=self._apply_platt_calibration,
                    progress_callback=self.progress_changed.emit,
                    cancel_event=self.cancel_event,
                )
            else:
                res = self._ml_service.benchmark_all_models_on_dataset(
                    dataset_import_id=self._dataset_import_id,
                    custom_threshold=self._custom_threshold,
                    apply_platt_calibration=self._apply_platt_calibration,
                    progress_callback=self.progress_changed.emit,
                    cancel_event=self.cancel_event,
                )
            self.completed.emit(res)
        except WorkerCancelledError as exc:
            logger.info("ModelBenchmarkWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("ModelBenchmarkWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
