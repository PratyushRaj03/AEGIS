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


def test_model_laboratory_cross_dataset_audit_tab_workflow(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify Cross-Dataset Audit tab runs QThread evaluation and renders metrics & shift audit."""
    df_src = make_synthetic_cicids_dataframe(24).copy()
    df_src.loc[df_src["Label"] == "DDoS", "Label"] = "Bot"
    df_ext = make_synthetic_cicids_dataframe(20).copy()

    src_csv = tmp_path / "morning.csv"
    ext_csv = tmp_path / "afternoon.csv"
    df_src.to_csv(src_csv, index=False)
    df_ext.to_csv(ext_csv, index=False)

    imp_src = isolated_context.dataset_service.import_csv_dataset(
        src_csv, dataset_key_hint="cicids2017"
    )
    imp_ext = isolated_context.dataset_service.import_csv_dataset(
        ext_csv, dataset_key_hint="cicids2017"
    )

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("model_laboratory") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, ModelLaboratoryPage)

        loop = QEventLoop()
        done_flag = {"ok": False}

        def _on_done():
            done_flag["ok"] = True
            loop.quit()

        lab.models_updated.connect(_on_done)
        QTimer.singleShot(12000, loop.quit)
        lab.start_cross_dataset_evaluation(
            mode="train_and_evaluate",
            source_import_id=imp_src["import_id"],
            external_import_id=imp_ext["import_id"],
            experiment_name="UI Cross Test A -> B",
            config=TrainingConfig(
                model_name="ui_cross_bin",
                algorithm="random_forest",
                n_estimators=15,
                max_depth=6,
                random_seed=42,
            ),
        )
        loop.exec()
        assert done_flag["ok"] is True

        assert lab._cross_metrics_table.rowCount() >= 10
        assert lab._cross_cm_table.rowCount() == 2
        assert lab._cross_shift_table.rowCount() > 0
        audit_txt = lab._cross_audit_viewer.toPlainText()
        assert "External Refit: False" in audit_txt
        assert "External Threshold Tuned: False" in audit_txt
        assert "Transfer Limitations" in audit_txt
    finally:
        window.close()


def test_model_laboratory_generalization_analysis_tab_workflow(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify Phase 3.5 Generalization Analysis tab runs worker and renders tables cleanly."""
    df_a = make_synthetic_cicids_dataframe(22).copy()
    df_a.loc[df_a["Label"] == "DDoS", "Label"] = "Bot"
    df_b = make_synthetic_cicids_dataframe(22).copy()

    path_a = tmp_path / "gen_a.csv"
    path_b = tmp_path / "gen_b.csv"
    df_a.to_csv(path_a, index=False)
    df_b.to_csv(path_b, index=False)

    imp_a = isolated_context.dataset_service.import_csv_dataset(
        path_a, dataset_key_hint="cicids2017"
    )
    imp_b = isolated_context.dataset_service.import_csv_dataset(
        path_b, dataset_key_hint="cicids2017"
    )

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("model_laboratory") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, ModelLaboratoryPage)

        loop = QEventLoop()
        done = {"ok": False}

        def _on_done():
            done["ok"] = True
            loop.quit()

        lab.models_updated.connect(_on_done)
        QTimer.singleShot(20000, loop.quit)
        lab.start_generalization_investigation(
            dataset_a_import_id=imp_a["import_id"],
            dataset_b_import_id=imp_b["import_id"],
            fast_mode=True,
        )
        loop.exec()
        assert done["ok"] is True

        assert lab._gen_candidates_table.rowCount() == 12
        assert lab._gen_splits_table.rowCount() == 6
        assert lab._gen_shift_table.rowCount() > 0
        summary_txt = lab._gen_summary_viewer.toPlainText()
        assert "Scientific Findings & Known Limitations" in summary_txt
    finally:
        window.close()
