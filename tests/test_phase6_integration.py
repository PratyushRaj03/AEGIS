"""Phase 6 integration, provenance, deduplication, migration, and UI tests."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import Event

import pytest
from PySide6.QtCore import QEventLoop, QTimer
from sqlalchemy import select, text

from app.agents.schemas import AgentInput
from app.core.application import ApplicationContext
from app.core.exceptions import ModelCompatibilityError, WorkerCancelledError
from app.database.database import DatabaseManager
from app.database.models.ml import FlowPrediction
from app.ml.trainer import TrainingConfig
from app.orchestration.schemas import InvestigationRequest
from app.ui.main_window import MainWindow
from app.ui.pages.investigation_lab_page import InvestigationLabPage
from tests.test_agents import _write_scan_and_flood_pcap
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def _seed_model_and_pcap(
    ctx: ApplicationContext,
    tmp_path: Path,
    *,
    algorithm: str = "random_forest",
    model_type: str = "supervised",
    model_name: str = "p6_rf_model",
    csv_name: str = "p6_train.csv",
    pcap_name: str = "p6_flows.pcap",
) -> tuple[dict, dict]:
    csv_path = tmp_path / csv_name
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    ds = ctx.dataset_service.import_csv_dataset(csv_path, dataset_key_hint="cicids2017")
    trained = ctx.ml_service.train_from_dataset_import(
        ds["import_id"],
        TrainingConfig(
            model_name=model_name,
            model_type=model_type,
            algorithm=algorithm,
            n_estimators=15,
            max_depth=6,
            random_seed=42,
        ),
    )
    pcap_path = tmp_path / pcap_name
    _write_scan_and_flood_pcap(pcap_path)
    cap = ctx.telemetry_service.import_pcap_file(pcap_path)
    return trained, cap


def test_ml_deduplication_multi_model_scoping_and_experiment_provenance(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Prevent duplicate predictions on repeat evaluation and isolate predictions per model."""
    rf_info, _ = _seed_model_and_pcap(
        isolated_context, tmp_path, algorithm="random_forest", model_name="p6_rf"
    )
    if_csv = tmp_path / "p6_if_train.csv"
    make_synthetic_cicids_dataframe(30).to_csv(if_csv, index=False)
    ds_if = isolated_context.dataset_service.import_csv_dataset(
        if_csv, dataset_key_hint="cicids2017"
    )
    if_info = isolated_context.ml_service.train_from_dataset_import(
        ds_if["import_id"],
        TrainingConfig(
            model_name="p6_iso",
            model_type="anomaly_detection",
            algorithm="isolation_forest",
            contamination=0.25,
            n_estimators=20,
            random_seed=42,
        ),
    )

    # First evaluation creates predictions with experiment_id provenance
    first = isolated_context.ml_service.evaluate_network_flows(rf_info["model_id"])
    assert first["newly_evaluated_count"] > 0
    assert first["reused_count"] == 0
    assert first["experiment_id"] == rf_info["experiment_id"]
    assert first["score_type"] == "probability"

    with isolated_context.database.session_scope() as session:
        rows = list(session.scalars(select(FlowPrediction)).all())
        assert len(rows) == first["evaluated_count"]
        assert all(r.experiment_id == rf_info["experiment_id"] for r in rows)
        assert all(r.evaluation_uid == first["evaluation_uid"] for r in rows)

    # Repeat evaluation with default force_re_evaluate=False creates ZERO duplicate DB rows
    second = isolated_context.ml_service.evaluate_network_flows(rf_info["model_id"])
    assert second["newly_evaluated_count"] == 0
    assert second["reused_count"] == first["evaluated_count"]
    assert second["evaluation_uid"] == "reused_cached"

    with isolated_context.database.session_scope() as session:
        total_after_reuse = len(list(session.scalars(select(FlowPrediction)).all()))
        assert total_after_reuse == first["evaluated_count"]

    # Explicit force_re_evaluate=True writes a new batch cleanly
    forced = isolated_context.ml_service.evaluate_network_flows(
        rf_info["model_id"], force_re_evaluate=True
    )
    assert forced["newly_evaluated_count"] == first["evaluated_count"]

    # IsolationForest outputs anomaly_score (never probabilities) without shadowing RF queries
    iso_res = isolated_context.ml_service.evaluate_network_flows(if_info["model_id"])
    assert iso_res["score_type"] == "anomaly_score"
    rf_preds = isolated_context.ml_service.get_latest_predictions_for_model(rf_info["model_id"])
    iso_preds = isolated_context.ml_service.get_latest_predictions_for_model(if_info["model_id"])
    assert rf_preds and all(p.model_id == rf_info["model_id"] for p in rf_preds.values())
    assert iso_preds and all(p.anomaly_score is not None for p in iso_preds.values())
    assert all(p.confidence_or_probability is None for p in iso_preds.values())


def test_threat_detection_agent_explanations_correlation_and_clean_verdict(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """ThreatDetectionAgent emits feature drivers, attribute clusters, and 0-alert verdicts."""
    rf_info, _ = _seed_model_and_pcap(isolated_context, tmp_path)
    flows = isolated_context.database.list_flows_by_ids(limit=200)
    shared_flows = [f for f in flows if f.src_ip == "198.51.100.44"]
    assert len(shared_flows) >= 2

    # Persist controlled suspicious predictions on 2 flows sharing src_ip to verify clustering
    isolated_context.database.save_flow_predictions(
        [
            {
                "flow_id": shared_flows[0].id,
                "model_id": rf_info["model_id"],
                "experiment_id": rf_info["experiment_id"],
                "evaluation_uid": "eval_test_cluster",
                "model_name": rf_info["model_name"],
                "model_version": rf_info["model_version"],
                "model_type": "supervised",
                "predicted_class": "DDoS",
                "confidence_or_probability": 0.56,
                "decision_threshold": 0.50,
            },
            {
                "flow_id": shared_flows[1].id,
                "model_id": rf_info["model_id"],
                "experiment_id": rf_info["experiment_id"],
                "evaluation_uid": "eval_test_cluster",
                "model_name": rf_info["model_name"],
                "model_version": rf_info["model_version"],
                "model_type": "supervised",
                "predicted_class": "DDoS",
                "confidence_or_probability": 0.89,
                "decision_threshold": 0.50,
            },
        ]
    )

    out = isolated_context.agent_service.run_agent(
        AgentInput(
            agent_id="threat_detection",
            parameters={
                "model_id": rf_info["model_id"],
                "run_inference_if_missing": False,
                "min_confidence": 0.5,
            },
        )
    )
    res = out["result"]
    assert res["status"] == "completed"
    findings = res["findings"]
    assert any(f["category"] == "ml_threat_prediction" for f in findings)
    assert any(
        f["category"] == "ml_attribute_cluster"
        and "no causal attack narrative inferred" in f["reasoning"]
        for f in findings
    )
    assert any(f["metadata"].get("is_uncertain") is True for f in findings)
    assert all(f["metadata"].get("is_verified_incident") is False for f in findings)

    # Clean verdict verification when all predictions are BENIGN
    clean_csv = tmp_path / "p6_clean_rf.csv"
    make_synthetic_cicids_dataframe(30).to_csv(clean_csv, index=False)
    ds2 = isolated_context.dataset_service.import_csv_dataset(
        clean_csv, dataset_key_hint="cicids2017"
    )
    rf2 = isolated_context.ml_service.train_from_dataset_import(
        ds2["import_id"],
        TrainingConfig(model_name="p6_clean_model", algorithm="random_forest", n_estimators=12),
    )
    isolated_context.database.save_flow_predictions(
        [
            {
                "flow_id": f.id,
                "model_id": rf2["model_id"],
                "experiment_id": rf2["experiment_id"],
                "evaluation_uid": "eval_clean_only",
                "model_name": rf2["model_name"],
                "model_version": rf2["model_version"],
                "model_type": "supervised",
                "predicted_class": "BENIGN",
                "confidence_or_probability": 0.94,
                "decision_threshold": 0.50,
            }
            for f in flows[:2]
        ]
    )
    clean_out = isolated_context.agent_service.run_agent(
        AgentInput(
            agent_id="threat_detection",
            parameters={"model_id": rf2["model_id"], "run_inference_if_missing": False},
        )
    )
    clean_res = clean_out["result"]
    assert clean_res["metrics"]["clean_verdict"] is True
    assert clean_res["metrics"]["suspicious_flagged"] == 0
    assert "0 suspicious predictions flagged" in clean_res["summary"]


def test_phase6_langgraph_ml_pipeline_epistemic_separation_and_sqlite_migration(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify full ML->Agents LangGraph workflow, epistemic buckets, and Phase 5->6 migration."""
    # 1. Verify backward-compatible migration from a pre-Phase-6 SQLite database
    old_db = tmp_path / "legacy_phase5.db"
    conn = sqlite3.connect(old_db)
    conn.execute(
        "CREATE TABLE system_events (id INTEGER PRIMARY KEY, level VARCHAR(16), "
        "source VARCHAR(64), title VARCHAR(160), detail TEXT)"
    )
    conn.execute(
        "CREATE TABLE flow_predictions (id INTEGER PRIMARY KEY, prediction_uid VARCHAR(36), "
        "flow_id INTEGER, model_id INTEGER, model_name VARCHAR(128), "
        "model_version VARCHAR(32), model_type VARCHAR(32), predicted_class VARCHAR(128))"
    )
    conn.execute(
        "INSERT INTO flow_predictions (id, prediction_uid, flow_id, model_id, model_name, "
        "model_version, model_type, predicted_class) "
        "VALUES (1, 'pred_old', 1, 1, 'old', 'v1', 'supervised', 'BENIGN')"
    )
    conn.execute(
        "CREATE TABLE investigations (id INTEGER PRIMARY KEY, investigation_uid VARCHAR(36), "
        "title VARCHAR(200), status VARCHAR(24))"
    )
    conn.execute(
        "INSERT INTO investigations (id, investigation_uid, title, status) "
        "VALUES (1, 'inv_old', 'Legacy Case', 'completed')"
    )
    conn.commit()
    conn.close()

    migrated = DatabaseManager(old_db)
    migrated.initialize(workspace_name="Test", app_version="0.6.0")
    try:
        with migrated.engine.connect() as sa_conn:
            fp_cols = {
                row[1]
                for row in sa_conn.execute(text("PRAGMA table_info(flow_predictions)")).fetchall()
            }
            inv_cols = {
                row[1]
                for row in sa_conn.execute(text("PRAGMA table_info(investigations)")).fetchall()
            }
            assert "experiment_id" in fp_cols and "evaluation_uid" in fp_cols
            assert "model_id" in inv_cols and "epistemic_sections_json" in inv_cols
            row_count = sa_conn.execute(text("SELECT COUNT(*) FROM investigations")).scalar_one()
            assert row_count == 1
    finally:
        migrated.dispose()

    # 2. Full end-to-end Phase 6 ML + Multi-Agent orchestration
    rf_info, cap_info = _seed_model_and_pcap(isolated_context, tmp_path)
    isolated_context.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps(
            {
                "indicators": {
                    "198.51.100.44": {
                        "severity": "critical",
                        "threat_type": "c2_scanner",
                        "description": "Phase 6 TI match",
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Phase 6 Integrated ML Investigation",
            request_type="full_investigation",
            model_id=rf_info["model_id"],
            capture_id=cap_info["capture_id"],
            max_steps=14,
        )
    )
    res = out["result"]
    assert res["status"] == "completed"
    seq_nodes = [step["node"] for step in res["execution_sequence"]]
    assert "ml_inference" in seq_nodes and "threat_detection" in seq_nodes
    assert seq_nodes.index("ml_inference") < seq_nodes.index("threat_detection")

    # Ensure ml_inference -> threat_detection reused predictions without duplicating rows
    with isolated_context.database.session_scope() as session:
        fp_rows = list(session.scalars(select(FlowPrediction)).all())
        assert len(fp_rows) == res["evaluated_flow_count"]

    assert res["selected_model"]["model_id"] == rf_info["model_id"]
    assert res["selected_model"]["sha256_verified"] is True
    assert res["evaluated_flow_count"] >= 3
    assert set(res["epistemic_sections"].keys()) == {
        "ml_predictions",
        "agent_interpretations",
        "threat_intelligence_matches",
        "verified_facts",
        "analyst_recommendations",
    }
    assert res["epistemic_sections"]["verified_facts"]
    assert res["epistemic_sections"]["threat_intelligence_matches"]
    assert res["epistemic_sections"]["analyst_recommendations"]
    for rec in res["epistemic_sections"]["analyst_recommendations"]:
        assert rec["metadata"]["automation_policy"] == "ADVISORY_ONLY_HUMAN_APPROVAL_REQUIRED"
        assert rec["metadata"]["auto_executed"] is False
    assert "cross-capture" in " ".join(
        res["confidence_assessment"].get("uncertainty_notes", [])
    ).lower()


def test_phase6_tampered_missing_model_and_partial_cancel_retention(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Tampered/missing models fail ML cleanly and mid-run cancel preserves ML context."""
    rf_info, _ = _seed_model_and_pcap(isolated_context, tmp_path)

    # Nonexistent model_id check raises ModelCompatibilityError when validated directly
    with pytest.raises(ModelCompatibilityError):
        isolated_context.ml_service.select_validated_model(99999)

    # Mid-graph cancel right after Step 1 (ml_inference) persists selected_model & step trace
    cancel_ev = Event()

    def _cancel_step2(_pct: int, msg: str) -> None:
        if "[Step 2/" in msg:
            cancel_ev.set()

    with pytest.raises(WorkerCancelledError):
        isolated_context.orchestration_service.run_investigation(
            InvestigationRequest(
                title="Phase 6 Partial Cancel",
                request_type="full_investigation",
                model_id=rf_info["model_id"],
            ),
            progress_callback=_cancel_step2,
            cancel_event=cancel_ev,
        )
    latest = isolated_context.orchestration_service.list_investigations(limit=1)[0]
    assert latest.status == "cancelled"
    assert latest.model_id == rf_info["model_id"]
    assert latest.evaluated_flow_count >= 1


def test_phase6_investigation_lab_ui_model_selector_ml_explanations_and_epistemic_tabs(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """InvestigationLabPage populates model dropdown and renders ML + epistemic separation views."""
    rf_info, _ = _seed_model_and_pcap(isolated_context, tmp_path, model_name="ui_p6_rf")

    window = MainWindow(isolated_context)
    try:
        assert window.navigate_to("investigation_lab") is True
        page = window.stack.currentWidget()
        assert isinstance(page, InvestigationLabPage)
        idx = page._model_combo.findData(rf_info["model_id"])
        assert idx >= 1
        page._model_combo.setCurrentIndex(idx)
        page._title_edit.setText("UI Phase 6 ML Investigation")

        loop = QEventLoop()
        done = {"ok": False, "err": None}
        page.investigation_updated.connect(lambda: (done.update(ok=True), loop.quit()))
        page._on_launch_clicked()
        if page._active_worker is not None:
            page._active_worker.failed.connect(lambda e: (done.update(err=e), loop.quit()))
        QTimer.singleShot(12_000, loop.quit)
        if not done["ok"]:
            loop.exec()
        qapp.processEvents()

        assert done["err"] is None and done["ok"] is True
        assert "ui_p6_rf" in page._ml_summary_view.toPlainText()
        assert "Flows Evaluated:" in page._ml_summary_view.toPlainText()
        assert "1. VERIFIED LOCAL FACTS" in page._epistemic_view.toPlainText()
        assert "2. ML PREDICTIONS" in page._epistemic_view.toPlainText()

        # Verify bucket filtering works cleanly
        b_idx = page._epistemic_combo.findData("verified_facts")
        page._epistemic_combo.setCurrentIndex(b_idx)
        qapp.processEvents()
        assert "1. VERIFIED LOCAL FACTS" in page._epistemic_view.toPlainText()
        assert "5. ADVISORY RECOMMENDATIONS" not in page._epistemic_view.toPlainText()
    finally:
        window.close()


def test_audit_math_accounting_flow_limit_provenance_and_epistemic_boundaries(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Audit flow_limit sync, prediction accounting, full provenance links & factual bounds."""
    rf_info, cap_info = _seed_model_and_pcap(isolated_context, tmp_path, model_name="audit_rf")
    isolated_context.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps(
            {
                "indicators": {
                    "198.51.100.44": {
                        "severity": "critical",
                        "threat_type": "scanner",
                        "description": "Audit IOC hit",
                    }
                }
            }
        ),
        encoding="utf-8",
    )

    out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Audit Accounting & Epistemic Bound",
            request_type="full_investigation",
            model_id=rf_info["model_id"],
            capture_id=cap_info["capture_id"],
            flow_limit=4,
            max_steps=14,
        )
    )
    res = out["result"]
    assert res["status"] == "completed"

    # 1. Flow limit parity across ml_inference, ThreatDetectionAgent, and ConsolidatedResult
    td_metrics = res["agent_results"]["threat_detection"]["metrics"]
    assert res["evaluated_flow_count"] == 4
    assert td_metrics["flows_evaluated"] == 4
    assert sum(res["prediction_summary"]["class_counts"].values()) == 4

    # 2. Suspicious flow accounting identity
    ca = res["confidence_assessment"]
    assert ca["ml_evaluated_flows"] == 4
    assert ca["ml_per_flow_findings"] + ca["ml_filtered_below_confidence"] == (
        res["suspicious_flow_count"]
    )

    # 3. Every per-flow ML finding references real FlowPrediction, MLExperiment, Model, and Flow
    allowed_fact_sources = {
        "sqlite_inventory",
        "model_registry",
        "ml_inference_batch",
        "network_flow",
        "network_flow_group",
        "system_log_group",
        "log_temporal_cluster",
        "security_log_entry",
        "local_threat_intel",
        "external_threat_intel",
    }
    for fact in res["epistemic_sections"]["verified_facts"]:
        assert fact["source"] in allowed_fact_sources
    for pred_f in res["epistemic_sections"]["ml_predictions"]:
        assert pred_f["metadata"].get("is_verified_incident") is False
        if pred_f["category"] == "ml_threat_prediction":
            meta = pred_f["metadata"]
            assert isinstance(meta.get("prediction_id"), int)
            assert meta.get("experiment_id") == rf_info["experiment_id"]
            assert meta.get("model_id") == rf_info["model_id"]
            assert isinstance(meta.get("flow_id"), int)
            assert pred_f["evidence_refs"]

    # 4. Partial epistemic sections preserved when cancelled right after Step 1
    cancel_ev = Event()

    def _cancel_step2(_pct: int, msg: str) -> None:
        if "[Step 2/" in msg:
            cancel_ev.set()

    with pytest.raises(WorkerCancelledError):
        isolated_context.orchestration_service.run_investigation(
            InvestigationRequest(
                title="Audit Partial Epistemic Cancel",
                request_type="full_investigation",
                model_id=rf_info["model_id"],
                flow_limit=4,
            ),
            progress_callback=_cancel_step2,
            cancel_event=cancel_ev,
        )
    latest = isolated_context.orchestration_service.list_investigations(limit=1)[0]
    partial_ep = json.loads(latest.epistemic_sections_json)
    partial_ca = json.loads(latest.confidence_assessment_json)
    assert partial_ep and "verified_facts" in partial_ep
    assert partial_ca["ml_evaluated_flows"] == 4


def test_audit_tampered_active_model_blocked_cleanly_in_orchestration(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Tampered active model fails SHA-256 cleanly in ml_inference & ThreatDetectionAgent."""
    rf_info, _ = _seed_model_and_pcap(isolated_context, tmp_path, model_name="tamper_rf")
    Path(rf_info["artifact_path"]).write_bytes(b"corrupted-weights-audit")

    out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Tampered Model Audit",
            request_type="full_investigation",
            model_id=rf_info["model_id"],
            max_steps=14,
        )
    )
    res = out["result"]
    assert res["status"] == "completed"
    seq_by_node = {step["node"]: step for step in res["execution_sequence"]}
    assert seq_by_node["ml_inference"]["status"] == "failed"
    assert seq_by_node["threat_detection"]["status"] == "failed"
    assert any("ml_inference failed cleanly" in m for m in res["missing_evidence"])
    assert any("threat_detection failed cleanly" in m for m in res["missing_evidence"])
    assert res["evaluated_flow_count"] == 0
