"""Reproducible Phase 8.2 performance benchmark harness (isolated tmp_path workspace)."""

from __future__ import annotations

import json
import os
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.utils import wrpcap  # noqa: E402

from app.core.application import bootstrap_application, shutdown_application  # noqa: E402
from app.incidents.schemas import IncidentFromInvestigationRequest  # noqa: E402
from app.ml.registry import ModelRegistry  # noqa: E402
from app.ml.trainer import TrainingConfig  # noqa: E402
from app.orchestration.schemas import InvestigationRequest  # noqa: E402
from app.ui.main_window import MainWindow  # noqa: E402
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe  # noqa: E402


def _make_benchmark_pcap(path: Path, packet_count: int = 3000) -> Path:
    packets = []
    base_ts = 1_700_000_000.0
    for idx in range(packet_count):
        sport = 40000 + (idx % 500)
        if idx % 5 == 0:
            pkt = (
                IP(src=f"198.51.100.{(idx % 20) + 1}", dst="10.0.0.10")
                / UDP(sport=sport, dport=53)
                / (b"A" * 40)
            )
        else:
            pkt = (
                IP(src=f"10.0.1.{(idx % 30) + 1}", dst="10.0.0.5")
                / TCP(sport=sport, dport=443 if idx % 2 == 0 else 80, flags="PA")
                / (b"X" * 96)
            )
        pkt.time = base_ts + idx * 0.002
        packets.append(pkt)
    wrpcap(str(path), packets)
    return path


def run_benchmark() -> dict[str, object]:
    """Run isolated end-to-end performance benchmark and return structured timings & RSS/peak."""
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance() or QApplication(sys.argv[:1])
    _ = app

    results: dict[str, object] = {}
    with tempfile.TemporaryDirectory(prefix="aegis_bench_", ignore_cleanup_errors=True) as tmp_str:
        tmp = Path(tmp_str)
        root_dir = tmp / "workstation"
        root_dir.mkdir(parents=True, exist_ok=True)

        # 1. Desktop Startup & Boot Benchmark
        tracemalloc.start()
        t0 = time.perf_counter()
        ctx = bootstrap_application(root_dir=root_dir, enable_console_logging=False)
        win = MainWindow(ctx)
        t_boot = time.perf_counter() - t0
        _, peak_boot = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        results["startup_sec"] = round(t_boot, 4)
        results["startup_peak_mb"] = round(peak_boot / (1024 * 1024), 2)

        try:
            # 2. CSV Import + Inspection + Normalization (12,000 rows)
            csv_path = tmp / "bench_12k.csv"
            df = make_synthetic_cicids_dataframe(12_000)
            df.to_csv(csv_path, index=False)

            tracemalloc.start()
            t0 = time.perf_counter()
            imp = ctx.dataset_service.import_csv_dataset(csv_path, dataset_key_hint="cicids2017")
            t_csv = time.perf_counter() - t0
            _, peak_csv = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            results["csv_12k_sec"] = round(t_csv, 4)
            results["csv_12k_rows_per_sec"] = round(12_000 / max(t_csv, 1e-6), 1)
            results["csv_12k_peak_mb"] = round(peak_csv / (1024 * 1024), 2)

            # 3. ML Training (synthetic 12k rows) & Repeated Model Load
            t0 = time.perf_counter()
            train_res = ctx.ml_service.train_from_dataset_import(
                imp["import_id"],
                TrainingConfig(
                    model_name="bench_rf",
                    algorithm="random_forest",
                    n_estimators=40,
                    max_depth=10,
                    random_seed=42,
                ),
            )
            t_train = time.perf_counter() - t0
            results["ml_train_12k_sec"] = round(t_train, 4)

            load_times: list[float] = []
            for _ in range(5):
                t_l0 = time.perf_counter()
                ModelRegistry.load_and_validate(
                    train_res["artifact_path"],
                    expected_sha256=ctx.database.get_trained_model(train_res["model_id"]).artifact_sha256,
                    allowed_dir=ctx.paths.models_dir,
                )
                load_times.append(time.perf_counter() - t_l0)
            results["model_load_5x_mean_ms"] = round(statistics.mean(load_times) * 1000.0, 2)

            # 4. PCAP Ingestion + Bidirectional Flow Extraction + SQLite Persistence (3,000 pkts)
            pcap_path = _make_benchmark_pcap(tmp / "bench_3k.pcap", packet_count=3000)
            tracemalloc.start()
            t0 = time.perf_counter()
            pcap_res = ctx.telemetry_service.import_pcap_file(pcap_path)
            t_pcap = time.perf_counter() - t0
            _, peak_pcap = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            flows_cnt = int(pcap_res["flows_extracted"])
            results["pcap_3k_pkts_sec"] = round(t_pcap, 4)
            results["pcap_flows_extracted"] = flows_cnt
            results["pcap_pkts_per_sec"] = round(3000 / max(t_pcap, 1e-6), 1)
            results["pcap_peak_mb"] = round(peak_pcap / (1024 * 1024), 2)

            # 5. ML Batch Inference Throughput on extracted flows
            t0 = time.perf_counter()
            eval_res = ctx.ml_service.evaluate_network_flows(
                train_res["model_id"], flow_limit=2000
            )
            t_inf = time.perf_counter() - t0
            eval_cnt = int(eval_res["evaluated_count"])
            results["inference_sec"] = round(t_inf, 4)
            results["inference_flows"] = eval_cnt
            results["inference_flows_per_sec"] = round(eval_cnt / max(t_inf, 1e-6), 1)

            # 6. SQLite Query Latency (overview + 500-flow filter + detections)
            t0 = time.perf_counter()
            for _ in range(10):
                ctx.database.get_network_overview()
                ctx.database.query_flows(limit=250)
                ctx.ml_service.query_detections(limit=250)
            t_db = (time.perf_counter() - t0) / 10.0
            results["db_ui_refresh_10x_avg_ms"] = round(t_db * 1000.0, 2)

            # 7. Coordinated LangGraph Investigation Duration
            t0 = time.perf_counter()
            inv_out = ctx.orchestration_service.run_investigation(
                InvestigationRequest(
                    title="Benchmark Investigation",
                    request_type="full_investigation",
                    model_id=train_res["model_id"],
                    flow_limit=500,
                )
            )
            t_inv = time.perf_counter() - t0
            results["investigation_sec"] = round(t_inv, 4)

            # 8. Incident Conversion + PDF & JSON Export Duration
            inc = ctx.incident_service.create_from_investigation(
                IncidentFromInvestigationRequest(
                    investigation_id=inv_out["investigation_id"],
                    severity="High",
                )
            )
            inc_id = inc["incident"].id
            t0 = time.perf_counter()
            pdf_res = ctx.report_service.export_report(inc_id, "PDF")
            t_pdf = time.perf_counter() - t0
            t0 = time.perf_counter()
            json_res = ctx.report_service.export_report(inc_id, "JSON")
            t_json = time.perf_counter() - t0
            results["pdf_export_sec"] = round(t_pdf, 4)
            results["pdf_bytes"] = pdf_res["file_size_bytes"]
            results["json_export_sec"] = round(t_json, 4)
            results["json_bytes"] = json_res["file_size_bytes"]
        finally:
            win.worker_coordinator.shutdown()
            win.close()
            win.deleteLater()
            shutdown_application(ctx)

    return results


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
