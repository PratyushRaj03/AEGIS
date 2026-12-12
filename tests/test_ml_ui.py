"""Integration tests for MLService, QThread training/inference workers, and Model Lab UI."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QEventLoop, QTimer
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.utils import wrpcap

from app.core.application import ApplicationContext
from app.ml.trainer import TrainingConfig
from app.ui.main_window import MainWindow
from app.ui.pages.model_laboratory_page import ModelLaboratoryPage
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.workers.ingestion_workers import WorkerCoordinator
from app.workers.ml_workers import MLTrainingWorker
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def _write_test_pcap(path: Path) -> None:
    pkts = [
        Ether() / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=50001, dport=443, flags="S"),
        Ether() / IP(src="10.0.0.9", dst="10.0.0.5") / TCP(sport=443, dport=50001, flags="SA"),
        Ether() / IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=50001, dport=443, flags="A"),
    ]
    for i, pkt in enumerate(pkts):
        pkt.time = 1_700_000_000.0 + i * 0.1
    wrpcap(str(path), pkts)


def test_model_laboratory_training_and_network_monitor_inference_workflow(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Full Phase 3 flow: import CSV + PCAP, train model via Qt worker, and score PCAP flows."""
    csv_path = tmp_path / "synthetic_cicids.csv"
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    ds_summary = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )

    pcap_path = tmp_path / "sample_flows.pcap"
    _write_test_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("model_laboratory") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, ModelLaboratoryPage)
        assert lab._overview_empty.isVisibleTo(lab) or lab._overview_table.rowCount() == 0

        # Train a RandomForest model via background QThread worker
        loop = QEventLoop()
        done_flag = {"trained": False}

        def _on_models_updated():
            done_flag["trained"] = True
            loop.quit()

        lab.models_updated.connect(_on_models_updated)
        QTimer.singleShot(12000, loop.quit)
        cfg = TrainingConfig(
            model_name="ui_rf_detector",
            algorithm="random_forest",
            n_estimators=20,
            max_depth=6,
            random_seed=42,
        )
        lab.start_training(ds_summary["import_id"], cfg)
        loop.exec()
        assert done_flag["trained"] is True

        assert lab._overview_table.rowCount() == 1
        assert lab._registry_table.rowCount() == 1
        assert lab._split_metrics_table.rowCount() > 0

        # Navigate to Network Monitor and score the imported PCAP flows using the trained model
        assert window.navigate_to("network_monitor") is True
        net = window.stack.currentWidget()
        assert isinstance(net, NetworkMonitorPage)
        assert len(net._ml_model_ids) == 1

        inf_loop = QEventLoop()
        inf_done = {"ok": False}

        def _on_scored():
            inf_done["ok"] = True
            inf_loop.quit()

        net.telemetry_updated.connect(_on_scored)
        QTimer.singleShot(8000, inf_loop.quit)
        net.start_flow_evaluation(net._ml_model_ids[0])
        inf_loop.exec()
        assert inf_done["ok"] is True

        assert net._flow_table.rowCount() == 1
        pred_text = net._flow_table.item(0, 8).text()
        assert "v1" in pred_text
        preds = isolated_context.ml_service.get_latest_predictions_by_flow()
        assert len(preds) == 1
    finally:
        window.close()


def test_ml_training_worker_cancellation(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Cancelling MLTrainingWorker must emit cancelled and mark experiment/job cancelled."""
    csv_path = tmp_path / "cancel_ml.csv"
    make_synthetic_cicids_dataframe(25).to_csv(csv_path, index=False)
    ds_summary = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )

    coordinator = WorkerCoordinator()
    cfg = TrainingConfig(model_name="cancel_rf", algorithm="random_forest", n_estimators=20)
    worker = MLTrainingWorker(isolated_context.ml_service, ds_summary["import_id"], cfg)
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
    exps = isolated_context.ml_service.list_experiments()
    assert any(e.status == "cancelled" for e in exps)
