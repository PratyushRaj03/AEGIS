"""UI and QThread background worker tests for Phase 5 Investigation Lab."""

from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer

from app.core.application import ApplicationContext
from app.orchestration.schemas import InvestigationRequest
from app.ui.main_window import MainWindow
from app.ui.pages.investigation_lab_page import InvestigationLabPage
from app.workers.ingestion_workers import WorkerCoordinator
from app.workers.orchestration_workers import OrchestrationWorker
from tests.test_agents import _write_scan_and_flood_pcap


def test_investigation_lab_ui_execution_progress_and_history(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """InvestigationLabPage executes LangGraph asynchronously and renders timeline & evidence."""
    pcap_path = tmp_path / "ui_inv.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)
    isolated_context.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps({"indicators": {"198.51.100.44": {"severity": "high", "threat_type": "scan"}}}),
        encoding="utf-8",
    )

    window = MainWindow(isolated_context)
    try:
        window.resize(1080, 680)
        assert window.navigate_to("investigation_lab") is True
        page = window.stack.currentWidget()
        assert isinstance(page, InvestigationLabPage)
        assert page._empty_notice.isVisibleTo(page)

        # Validation error on empty title
        page._title_edit.setText("   ")
        page._on_launch_clicked()
        assert "cannot be empty" in page._progress_lbl.text()

        # Launch coordinated investigation via background QThread worker
        page._title_edit.setText("UI Orchestrated Investigation")
        page._focus_edit.setText("198.51.100.44")

        loop = QEventLoop()
        state = {"done": False, "failed": None}
        page.investigation_updated.connect(lambda: (state.update(done=True), loop.quit()))
        page._on_launch_clicked()
        if page._active_worker is not None:
            page._active_worker.failed.connect(lambda err: (state.update(failed=err), loop.quit()))
        QTimer.singleShot(10_000, loop.quit)
        if not state["done"]:
            loop.exec()
        qapp.processEvents()

        assert state["failed"] is None
        assert state["done"] is True
        assert page._timeline_table.rowCount() >= 3
        assert page._findings_table.rowCount() >= 1
        assert page._evidence_table.rowCount() >= 1
        assert page._recs_table.rowCount() >= 1
        assert page._history_table.rowCount() >= 1

        page._history_table.selectRow(0)
        qapp.processEvents()
        assert "COMPLETED" in page._history_preview.toPlainText()
    finally:
        window.close()


def test_orchestration_worker_cancellation(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Cancelling OrchestrationWorker cleanly exits QThread and records cancelled DB state."""
    coord = WorkerCoordinator()
    worker = OrchestrationWorker(
        isolated_context.orchestration_service,
        InvestigationRequest(title="Worker Cancel Investigation"),
    )
    worker.request_cancel()

    loop = QEventLoop()
    state = {"cancelled": False}

    def _on_cancelled(_msg: str) -> None:
        state["cancelled"] = True
        loop.quit()

    worker.cancelled.connect(_on_cancelled)
    QTimer.singleShot(5000, loop.quit)
    thread = coord.start_worker(worker)
    thread.finished.connect(loop.quit)
    loop.exec()
    coord.shutdown()
    coord.deleteLater()
    qapp.processEvents()

    assert state["cancelled"] is True
    records = isolated_context.orchestration_service.list_investigations(limit=5)
    assert records and records[0].status == "cancelled"


def test_investigation_lab_oversized_input_rejected_safely(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Oversized focus indicator lists render clean UI validation errors without crashing."""
    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("investigation_lab") is True
        page = window.stack.currentWidget()
        assert isinstance(page, InvestigationLabPage)
        page._title_edit.setText("Oversized Input UI Check")
        page._focus_edit.setText(",".join(f"192.0.2.{i}" for i in range(105)))
        page._on_launch_clicked()
        qapp.processEvents()
        assert "Invalid request input" in page._progress_lbl.text()
        assert page._context_badge.text() == "INVALID INPUT"
    finally:
        window.close()
