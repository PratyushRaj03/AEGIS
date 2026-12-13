"""UI and background QThread worker tests for Phase 4 AI Agents workspace."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer

from app.agents.schemas import AgentInput
from app.core.application import ApplicationContext
from app.ui.main_window import MainWindow
from app.ui.pages.ai_agents_page import AIAgentsPage
from app.workers.agent_workers import AgentExecutionWorker
from app.workers.ingestion_workers import WorkerCoordinator
from tests.test_agents import _write_scan_and_flood_pcap


def test_ai_agents_ui_execution_inspection_and_history(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Running an agent from AIAgentsPage updates roster, findings, evidence, and history."""
    pcap_path = tmp_path / "ui_agent.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("ai_agents") is True
        page = window.stack.currentWidget()
        assert isinstance(page, AIAgentsPage)
        assert page._roster_table.rowCount() == 6

        # Configure thresholds and execute selected Network Monitoring Agent asynchronously
        page._params_editor.setPlainText(
            '{"scan_port_fanout_threshold": 5, "high_packet_rate_threshold": 100.0}'
        )
        loop = QEventLoop()
        done = {"completed": False, "failed": None}

        def _on_agents_updated() -> None:
            done["completed"] = True
            loop.quit()

        page.agents_updated.connect(_on_agents_updated)
        page._on_run_agent_clicked()
        if page._active_worker is not None:
            page._active_worker.failed.connect(lambda err: (done.update(failed=err), loop.quit()))
        QTimer.singleShot(8000, loop.quit)
        if not done["completed"]:
            loop.exec()

        qapp.processEvents()
        assert done["failed"] is None
        assert done["completed"] is True
        assert page._history_table.rowCount() >= 1
        assert page._findings_table.rowCount() >= 1
        assert page._evidence_table.rowCount() >= 1
        assert "flows_inspected" in page._raw_metrics_view.toPlainText()

        # Verify invalid parameter JSON shows clear error message cleanly without crashing
        page._params_editor.setPlainText("{invalid-json")
        page._on_run_agent_clicked()
        assert "Parameter JSON error" in page._banner_label.text()
    finally:
        window.close()


def test_agent_execution_worker_cancellation(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Cancelling AgentExecutionWorker cleanly transitions status and unwinds QThread."""
    coord = WorkerCoordinator()
    worker = AgentExecutionWorker(
        isolated_context.agent_service,
        AgentInput(agent_id="log_analysis"),
    )
    worker.request_cancel()

    loop = QEventLoop()
    state = {"cancelled": False, "finished": False}
    worker.cancelled.connect(lambda _msg: state.update(cancelled=True))

    thread = coord.start_worker(worker)
    thread.finished.connect(lambda: (state.update(finished=True), loop.quit()))
    QTimer.singleShot(4000, loop.quit)
    if not state["finished"]:
        loop.exec()

    coord.shutdown()
    assert state["cancelled"] is True
    assert state["finished"] is True
    runs = isolated_context.agent_service.list_runs(agent_id="log_analysis", limit=5)
    assert runs and runs[0].status == "cancelled"


def test_ai_agents_page_all_six_agents_selection_and_responsive_min_size(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Selecting all 6 agents at minimum 1080x680 size shows clean empty/error states."""
    window = MainWindow(isolated_context)
    try:
        window.resize(1080, 680)
        assert window.navigate_to("ai_agents") is True
        page = window.stack.currentWidget()
        assert isinstance(page, AIAgentsPage)
        assert page._roster_table.rowCount() == 6

        for row in range(6):
            page._roster_table.selectRow(row)
            qapp.processEvents()
            assert page._empty_output_notice.isVisibleTo(page)
            assert page._params_editor.toPlainText().strip().startswith("{")

        # Execute Incident Response honestly with zero upstream findings (async via worker)
        page._select_agent("incident_response")
        loop = QEventLoop()
        state = {"done": False}
        page.agents_updated.connect(lambda: (state.update(done=True), loop.quit()))
        page._on_run_agent_clicked()
        QTimer.singleShot(5000, loop.quit)
        if not state["done"]:
            loop.exec()
        qapp.processEvents()

        assert state["done"] is True
        assert page._history_table.rowCount() >= 1
        page._history_table.selectRow(0)
        qapp.processEvents()
        assert "0 findings matched" in page._finding_detail.toPlainText()
        assert "0 traceable evidence" in page._evidence_detail.toPlainText()
        assert "No investigation or upstream findings" in page._history_preview.toPlainText()
    finally:
        window.close()
