"""Integration tests for Phase 2 services, QThread cancellation, Network Monitor, and Logs UI."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.core.application import ApplicationContext
from app.ui.main_window import MainWindow
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.ui.pages.system_logs_page import SystemLogsPage
from app.workers.ingestion_workers import PcapImportWorker, WorkerCoordinator


def _create_test_pcap(path: Path, count: int = 12) -> None:
    packets = []
    for idx in range(count):
        if idx % 2 == 0:
            pkt = (
                Ether()
                / IP(src="10.0.0.10", dst="10.0.0.20")
                / TCP(sport=40000 + idx, dport=443, flags="S")
            )
        else:
            pkt = (
                Ether()
                / IP(src="10.0.0.20", dst="10.0.0.10")
                / UDP(sport=53, dport=50000 + idx)
            )
        pkt.time = 1_700_000_000.0 + idx * 0.25
        packets.append(pkt)
    wrpcap(str(path), packets)


def _create_test_csv(path: Path) -> None:
    content = (
        "dur,proto,service,state,spkts,dpkts,sbytes,dbytes,rate,smean,dmean,sinpkt,dinpkt,"
        "attack_cat,label\n"
        "0.5,tcp,http,FIN,6,4,600,1200,20.0,100,300,50,60,Normal,0\n"
        "0.2,udp,dns,INT,2,0,140,0,10.0,70,0,20,0,Reconnaissance,1\n"
    )
    path.write_text(content, encoding="utf-8")


def test_network_monitor_ui_pcap_and_csv_import_workflow(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """NetworkMonitorPage must run background imports, update overview cards, charts, and tables."""
    pcap_path = tmp_path / "ui_test.pcap"
    csv_path = tmp_path / "ui_unsw.csv"
    _create_test_pcap(pcap_path, count=10)
    _create_test_csv(csv_path)

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("network_monitor") is True
        page = window.stack.currentWidget()
        assert isinstance(page, NetworkMonitorPage)

        # Wait for PCAP worker completion via QEventLoop
        loop = QEventLoop()
        completed_flag = {"pcap": False, "csv": False}

        def _on_updated():
            if not completed_flag["pcap"]:
                completed_flag["pcap"] = True
                loop.quit()
            else:
                completed_flag["csv"] = True
                loop.quit()

        page.telemetry_updated.connect(_on_updated)
        QTimer.singleShot(8000, loop.quit)
        page.start_pcap_import(pcap_path)
        loop.exec()
        assert completed_flag["pcap"] is True

        assert page._metric_cards["packets"]._value_label.text() == "10"
        assert page._flow_table.rowCount() > 0
        assert page._charts_container.isVisibleTo(page) or not page._charts_empty.isVisible()

        # Run CSV import next
        QTimer.singleShot(8000, loop.quit)
        page.start_csv_import(csv_path, dataset_key_hint="unsw_nb15")
        loop.exec()
        assert completed_flag["csv"] is True
        assert page._dataset_imports_table.rowCount() == 1
        assert page._jobs_table.rowCount() >= 2
    finally:
        window.close()


def test_background_worker_cancellation(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Cancelling a worker must emit cancelled and record cancelled status in SQLite."""
    pcap_path = tmp_path / "cancel_worker.pcap"
    _create_test_pcap(pcap_path, count=4)

    coordinator = WorkerCoordinator()
    worker = PcapImportWorker(isolated_context.telemetry_service, pcap_path)
    worker.request_cancel()

    loop = QEventLoop()
    outcome = {"cancelled": False}

    def _on_cancelled(_msg: str):
        outcome["cancelled"] = True
        loop.quit()

    worker.cancelled.connect(_on_cancelled)
    QTimer.singleShot(5000, loop.quit)
    thread = coordinator.start_worker(worker)
    thread.finished.connect(loop.quit)
    loop.exec()
    coordinator.shutdown()
    coordinator.deleteLater()
    qapp.processEvents()

    assert outcome["cancelled"] is True
    jobs = isolated_context.telemetry_service.list_jobs()
    assert any(job.status == "cancelled" for job in jobs)


def test_system_logs_enhanced_controls_preserve_log_file(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """SystemLogsPage supports search, level/timestamp filters, and clear without deleting logs."""
    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("system_logs") is True
        logs_page = window.stack.currentWidget()
        assert isinstance(logs_page, SystemLogsPage)

        assert isolated_context.log_file.exists()
        original_size = isolated_context.log_file.stat().st_size
        assert original_size > 0

        logs_page.set_search_text("Bootstrapping AEGIS")
        qapp.processEvents()
        assert "Bootstrapping AEGIS" in logs_page._viewer.toPlainText()

        logs_page.clear_display()
        assert logs_page._viewer.toPlainText() == ""
        assert isolated_context.log_file.exists()
        assert isolated_context.log_file.stat().st_size == original_size

        logs_page.reload_from_disk()
        assert "Bootstrapping AEGIS" in logs_page._viewer.toPlainText()
    finally:
        window.close()
