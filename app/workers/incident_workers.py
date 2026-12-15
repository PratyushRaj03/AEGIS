"""Background Qt QThread worker for Phase 7 asynchronous PDF/JSON report export."""

from __future__ import annotations

from PySide6.QtCore import Slot

from app.core.exceptions import WorkerCancelledError
from app.services.report_service import ReportService
from app.workers.ingestion_workers import BaseIngestionWorker


class ReportExportWorker(BaseIngestionWorker):
    """Executes PDF or JSON report export off the GUI thread cleanly."""

    def __init__(
        self,
        report_service: ReportService,
        *,
        incident_id: int,
        report_format: str,
        custom_filename: str | None = None,
        force_regenerate: bool = False,
    ) -> None:
        super().__init__()
        self._service = report_service
        self._incident_id = incident_id
        self._report_format = report_format
        self._custom_filename = custom_filename
        self._force_regenerate = force_regenerate

    @Slot()
    def run(self) -> None:
        try:
            summary = self._service.export_report(
                self._incident_id,
                self._report_format,
                custom_filename=self._custom_filename,
                force_regenerate=self._force_regenerate,
                progress_callback=self.progress_changed.emit,
                cancel_event=self.cancel_event,
            )
            self.completed.emit(summary)
        except WorkerCancelledError as exc:
            self.cancelled.emit(str(exc))
        except Exception as exc:
            self.failed.emit(str(exc))
        finally:
            self.finished.emit()
