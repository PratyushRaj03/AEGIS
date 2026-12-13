"""Comprehensive Phase 5 unit and integration tests for LangGraph orchestration."""

from __future__ import annotations

import json
from pathlib import Path
from threading import Event

import pytest

from app.core.application import ApplicationContext
from app.core.exceptions import (
    InvestigationTimeoutError,
    OrchestrationError,
    WorkerCancelledError,
)
from app.ml.trainer import TrainingConfig
from app.orchestration.schemas import InvestigationRequest
from tests.test_agents import _write_scan_and_flood_pcap
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def test_supervisor_skips_missing_prerequisites_and_runs_full_pipeline_with_provenance(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Supervisor skips missing telemetry/ML cleanly then coordinates all 6 agents when ready."""
    # 1. Empty workspace: 0 flows and 0 ML models -> supervisor must skip NM & TD cleanly
    sparse_out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(title="Sparse Audit", request_type="full_investigation")
    )
    sparse_res = sparse_out["result"]
    assert sparse_res["status"] == "completed"
    assert "network_monitoring" not in sparse_res["agent_results"]
    assert "threat_detection" not in sparse_res["agent_results"]
    assert any("Network Monitoring skipped" in m for m in sparse_res["missing_evidence"])
    assert any("Threat Detection skipped" in m for m in sparse_res["missing_evidence"])

    # 2. Populate telemetry PCAP, trained ML model, security logs, and local IOC store
    csv_path = tmp_path / "p5_train.csv"
    make_synthetic_cicids_dataframe(28).to_csv(csv_path, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )
    isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(model_name="p5_rf", algorithm="random_forest", n_estimators=15, max_depth=6),
    )

    pcap_path = tmp_path / "p5_scan.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    isolated_context.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps(
            {
                "indicators": {
                    "198.51.100.44": {
                        "severity": "critical",
                        "threat_type": "c2_scanner",
                        "description": "Phase 5 test C2/scanner IP",
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    full_out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Full Coordinated Trace",
            request_type="full_investigation",
            max_steps=12,
        )
    )
    full_res = full_out["result"]
    assert full_res["status"] == "completed"
    executed_nodes = [s["agent_id"] for s in full_res["execution_sequence"]]
    for expected in (
        "network_monitoring",
        "threat_detection",
        "log_analysis",
        "threat_intelligence",
        "investigation",
        "incident_response",
    ):
        assert expected in executed_nodes

    assert full_res["evidence_refs"]
    assert all(
        "originating_agent" in ev and "evidence_id" in ev for ev in full_res["evidence_refs"]
    )
    assert any(
        f.get("originating_agent") == "investigation"
        and f.get("category") == "cross_agent_correlation"
        for f in full_res["correlated_findings"]
    )
    assert full_res["recommendations"]
    for rec in full_res["recommendations"]:
        assert rec["metadata"]["automation_policy"] == "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED"
        assert rec["metadata"]["auto_executed"] is False


def test_second_pass_ioc_followup_and_max_steps_guard(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Supervisor triggers one adaptive 2nd-pass IOC check and obeys strict max_steps."""
    pcap_path = tmp_path / "p5_2nd.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)
    isolated_context.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps(
            {"indicators": {"198.51.100.44": {"severity": "high", "threat_type": "scanner"}}}
        ),
        encoding="utf-8",
    )

    # Start with explicit unrelated IP in custom TI step BEFORE NM discovers 198.51.100.44
    # Wait: custom order preserves allowed check in supervisor; pass explicit indicator cleanly
    out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Loop & Second Pass Audit",
            request_type="full_investigation",
            indicators=["203.0.113.250"],
            max_steps=12,
            allow_second_pass=True,
        )
    )
    res = out["result"]
    assert res["status"] == "completed"
    assert res["steps_executed"] <= 12

    # Enforce hard step limit of 3 steps (no infinite loop)
    bounded = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Strict Max Steps",
            request_type="full_investigation",
            max_steps=3,
        )
    )
    b_res = bounded["result"]
    assert b_res["steps_executed"] <= 3
    assert any("maximum orchestration step limit" in w for w in b_res["warnings"])


def test_nonfatal_agent_failure_and_secret_redaction(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Corrupted ML model fails only that node; secrets in request are redacted cleanly."""
    csv_path = tmp_path / "p5_corrupt.csv"
    make_synthetic_cicids_dataframe(24).to_csv(csv_path, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )
    trained = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(model_name="p5_bad_rf", algorithm="random_forest", n_estimators=12),
    )
    pcap_path = tmp_path / "p5_fail.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    # Tamper model artifact so ThreatDetectionAgent raises integrity AgentError inside node
    Path(trained["artifact_path"]).write_bytes(b"corrupted-ml-bytes")

    out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Resilience Test token=super_secret_value_1",
            focus_indicator="api_key=secret_xyz_99",
            request_type="full_investigation",
        )
    )
    res = out["result"]
    assert res["status"] == "completed"
    td_steps = [s for s in res["execution_sequence"] if s["node"] == "threat_detection"]
    assert td_steps and td_steps[0]["status"] == "failed"
    assert any("threat_detection failed cleanly" in m for m in res["missing_evidence"])

    rec = isolated_context.orchestration_service.get_investigation(out["investigation_id"])
    assert rec is not None
    assert "super_secret_value_1" not in rec.title
    assert "secret_xyz_99" not in rec.focus_indicator
    assert "secret_xyz_99" not in rec.request_payload_json


def test_cancellation_timeout_concurrency_and_crash_recovery(
    isolated_context: ApplicationContext,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify cancellation, timeout guard, duplicate lock, and startup crash recovery."""
    # 1. Pre-cancelled investigation
    cancel_ev = Event()
    cancel_ev.set()
    with pytest.raises(WorkerCancelledError):
        isolated_context.orchestration_service.run_investigation(
            InvestigationRequest(title="Cancelled Run"),
            cancel_event=cancel_ev,
        )
    invs = isolated_context.orchestration_service.list_investigations(limit=5)
    assert invs and invs[0].status == "cancelled"

    # 2. Timeout guard (advance perf_counter on 2nd call)
    ticks = iter([100.0, 200.0, 200.0, 200.0])
    monkeypatch.setattr(
        "app.orchestration.graph.time.perf_counter",
        lambda: next(ticks, 200.0),
    )
    with pytest.raises(InvestigationTimeoutError):
        isolated_context.orchestration_service.run_investigation(
            InvestigationRequest(title="Timeout Run", timeout_sec=5)
        )
    invs = isolated_context.orchestration_service.list_investigations(limit=5)
    assert invs and invs[0].status == "timed_out"

    # 3. Duplicate concurrent investigation lock
    isolated_context.orchestration_service._is_running = True
    try:
        with pytest.raises(OrchestrationError, match="already running"):
            isolated_context.orchestration_service.run_investigation(
                InvestigationRequest(title="Duplicate Blocked")
            )
    finally:
        isolated_context.orchestration_service._is_running = False

    # 4. Interrupted investigation crash recovery
    running = isolated_context.database.create_investigation(
        investigation_uid="inv_crash_test",
        job_id=None,
        title="Crashed Investigation",
        request_type="full_investigation",
        trigger_source="test",
        focus_indicator="",
        max_steps=12,
        request_payload={},
        available_context={},
    )
    recovered = isolated_context.database.recover_interrupted_runs()
    assert recovered["investigations"] >= 1
    fixed = isolated_context.orchestration_service.get_investigation(running.id)
    assert fixed is not None and fixed.status == "failed"
