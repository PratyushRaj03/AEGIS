"""Qt QThread workers and lifecycle coordinator for background ingestion tasks."""

from __future__ import annotations

from pathlib import Path
from threading import Event

from PySide6.QtCore import QCoreApplication, QObject, QThread, Signal, Slot

from app.config.logging_config import get_logger
from app.core.exceptions import WorkerCancelledError
from app.services.dataset_service import DatasetService
from app.services.telemetry_service import TelemetryService

logger = get_logger("workers.ingestion")


class BaseIngestionWorker(QObject):
    """Base QObject worker executed inside a dedicated QThread."""

    progress_changed = Signal(int, str)
    completed = Signal(object)
    cancelled = Signal(str)
    failed = Signal(str)
    finished = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.cancel_event = Event()

    def request_cancel(self) -> None:
        """Signal cooperative cancellation to the running pipeline."""
        self.cancel_event.set()


class PcapImportWorker(BaseIngestionWorker):
    """Runs offline PCAP/PCAPNG streaming ingestion off the Qt GUI thread."""

    def __init__(self, telemetry_service: TelemetryService, file_path: Path | str) -> None:
        super().__init__()
        self._service = telemetry_service
        self._file_path = Path(file_path)

    @Slot()
    def run(self) -> None:
        """Execute PCAP ingestion and emit typed Qt lifecycle signals."""
        try:
            summary = self._service.import_pcap_file(
                self._file_path,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("PcapImportWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("PcapImportWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class DatasetImportWorker(BaseIngestionWorker):
    """Runs CSV dataset inspection, normalization, and persistence off the GUI thread."""

    def __init__(
        self,
        dataset_service: DatasetService,
        file_path: Path | str,
        *,
        dataset_key_hint: str | None = None,
    ) -> None:
        super().__init__()
        self._service = dataset_service
        self._file_path = Path(file_path)
        self._dataset_key_hint = dataset_key_hint

    @Slot()
    def run(self) -> None:
        """Execute CSV dataset import and emit typed Qt lifecycle signals."""
        try:
            summary = self._service.import_csv_dataset(
                self._file_path,
                dataset_key_hint=self._dataset_key_hint,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            logger.info("DatasetImportWorker cancelled: %s", exc)
            self.cancelled.emit(str(exc))
        except Exception as exc:
            logger.error("DatasetImportWorker failed: %s", exc)
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()


class WorkerCoordinator(QObject):
    """Manages active QThread workers and guarantees safe cancellation on shutdown."""

    def __init__(self, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self._active: list[tuple[QThread, BaseIngestionWorker]] = []
        self._orphaned: list[tuple[QThread, BaseIngestionWorker]] = []

    def start_worker(self, worker: BaseIngestionWorker) -> QThread:
        """Move worker to a new QThread, wire cleanup on the main thread, and start."""
        thread = QThread(self)
        worker.moveToThread(thread)
        pair = (thread, worker)
        self._active.append(pair)

        def _on_thread_finished() -> None:
            if pair in self._active:
                self._active.remove(pair)
            if pair in self._orphaned:
                self._orphaned.remove(pair)
            worker.deleteLater()
            thread.deleteLater()

        thread.started.connect(worker.run)
        worker.finished.connect(thread.quit)
        thread.finished.connect(_on_thread_finished)
        thread.start()
        return thread

    def cancel_all(self) -> None:
        """Request cooperative cancellation for all running background jobs."""
        for _thread, worker in list(self._active):
            worker.request_cancel()

    def active_count(self) -> int:
        """Return count of currently active worker threads."""
        return len(self._active)

    def shutdown(self, timeout_ms: int = 5000) -> bool:
        """Cancel active jobs and wait cleanly; detach timed-out threads to prevent Qt abort."""
        self.cancel_all()
        all_stopped = True
        for thread, worker in list(self._active):
            if thread.isRunning():
                thread.quit()
                if not thread.wait(timeout_ms):
                    all_stopped = False
                    logger.warning(
                        "Background worker %s did not exit within %dms on shutdown; detaching.",
                        type(worker).__name__,
                        timeout_ms,
                    )
                    thread.setParent(None)
                    self._orphaned.append((thread, worker))
        self._active.clear()
        QCoreApplication.processEvents()
        return all_stopped
