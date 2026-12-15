"""Comprehensive Phase 7 tests for incident lifecycle, evidence, PDF/JSON reports, and UI."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import Event

import pytest
from PySide6.QtCore import QEventLoop, QTimer
from sqlalchemy import text

from app.core.application import ApplicationContext
from app.core.exceptions import IncidentError, ReportGenerationError, WorkerCancelledError
from app.database.database import DatabaseManager
from app.incidents.schemas import (
    IncidentCreateRequest,
    IncidentFromInvestigationRequest,
    IncidentNoteRequest,
    IncidentUpdateRequest,
    ManualEvidenceRequest,
)
from app.ml.trainer import TrainingConfig
from app.orchestration.schemas import InvestigationRequest
from app.services.report_service import ReportService
from app.ui.main_window import MainWindow
from app.ui.pages.incident_reports_page import IncidentReportsPage
from app.ui.pages.investigation_lab_page import InvestigationLabPage
from app.workers.incident_workers import ReportExportWorker
from app.workers.ingestion_workers import WorkerCoordinator
from tests.test_agents import _write_scan_and_flood_pcap
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def _create_completed_ml_investigation(ctx: ApplicationContext, tmp_path: Path) -> int:
    csv_path = tmp_path / "p7_train.csv"
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    ds = ctx.dataset_service.import_csv_dataset(csv_path, dataset_key_hint="cicids2017")
    trained = ctx.ml_service.train_from_dataset_import(
        ds["import_id"],
        TrainingConfig(model_name="p7_rf", algorithm="random_forest", n_estimators=15, max_depth=6),
    )
    pcap_path = tmp_path / "p7_flows.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    cap = ctx.telemetry_service.import_pcap_file(pcap_path)

    ctx.paths.threat_intel_dir.joinpath("local_indicators.json").write_text(
        json.dumps(
            {
                "indicators": {
                    "198.51.100.44": {
                        "severity": "critical",
                        "threat_type": "c2_scanner",
                        "description": "Phase 7 TI match",
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out = ctx.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Phase 7 ML+Agent Case token=secret_abc_99",
            request_type="full_investigation",
            model_id=trained["model_id"],
            capture_id=cap["capture_id"],
            max_steps=14,
        )
    )
    return int(out["investigation_id"])


def test_manual_incident_lifecycle_status_transitions_severity_and_notes(
    isolated_context: ApplicationContext,
) -> None:
    """Verify manual incident lifecycle, severity updates, closed_at, and analyst notes."""
    svc = isolated_context.incident_service
    rec = svc.create_manual_incident(
        IncidentCreateRequest(
            title="Suspicious Auth Burst token=leak_me_1",
            description="Observed repeated login failures password=super_secret_pw.",
            category="Authentication Anomaly",
            severity="High",
            assigned_analyst="Analyst One",
        )
    )
    assert rec.status == "New"
    assert rec.severity == "High"
    assert rec.confirmation_state == "Suspected"
    assert "leak_me_1" not in rec.title
    assert "super_secret_pw" not in rec.description

    for next_status in ("Investigating", "Contained", "Resolved", "Closed"):
        rec = svc.update_incident(
            rec.id,
            IncidentUpdateRequest(
                status=next_status,
                severity="Critical" if next_status == "Contained" else None,
                confirmation_state="Confirmed" if next_status == "Resolved" else None,
                reason=f"Transitioning to {next_status}",
            ),
            actor="Lead Responder",
        )
        assert rec.status == next_status
        if next_status == "Closed":
            assert rec.closed_at is not None

    # Re-opening clears closed_at cleanly
    reopened = svc.update_incident(
        rec.id, IncidentUpdateRequest(status="Investigating", reason="New evidence"), actor="Lead"
    )
    assert reopened.closed_at is None
    assert reopened.confirmation_state == "Confirmed"

    note = svc.add_note(
        rec.id,
        IncidentNoteRequest(
            note_type="conclusion",
            author="Lead Responder",
            content="Verified host compromise via api_key=my_secret_key_77",
        ),
    )
    assert "my_secret_key_77" not in note.content

    added_manual = svc.add_manual_evidence(
        rec.id,
        ManualEvidenceRequest(
            source_reference="syslog_auth_01",
            description="SSH key mismatch trace",
            payload={"host": "10.0.0.5"},
        ),
        author="Lead Responder",
    )
    assert added_manual == 1

    bundle = svc.get_incident_bundle(rec.id)
    assert len(bundle["notes"]) == 1
    assert any(ev.is_analyst_generated for ev in bundle["evidence_items"])
    assert len(bundle["history"]) >= 6


def test_investigation_to_incident_conversion_provenance_dedup_and_never_autoconfirms(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Converting investigations yields Suspected incidents with deduplicated SHA-256 evidence."""
    inv_id = _create_completed_ml_investigation(isolated_context, tmp_path)
    svc = isolated_context.incident_service

    conv = svc.create_from_investigation(
        IncidentFromInvestigationRequest(investigation_id=inv_id, assigned_analyst="SOC Tier 2")
    )
    inc = conv["incident"]
    assert inc.confirmation_state == "Suspected"  # Never auto-confirmed from ML/agent outputs
    assert inc.status == "Investigating"
    assert inc.primary_investigation_id == inv_id
    assert conv["evidence_added"] > 0

    bundle = svc.get_incident_bundle(inc.id)
    ev_items = bundle["evidence_items"]
    assert ev_items
    assert all(not ev.is_analyst_generated for ev in ev_items)
    assert all(len(ev.sha256_hash) == 64 for ev in ev_items)
    assert any(ev.epistemic_tier == "ml_predictions" for ev in ev_items)
    assert any(ev.epistemic_tier == "verified_facts" for ev in ev_items)
    assert any(ev.epistemic_tier == "threat_intelligence_matches" for ev in ev_items)

    # Linking same investigation again must not duplicate evidence rows
    relink = svc.link_investigation(inc.id, inv_id)
    assert relink["newly_linked"] is False
    assert relink["evidence_added"] == 0

    # Linking a second distinct investigation appends its ID and evidence cleanly
    inv2_out = isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Follow-up Log Audit",
            request_type="log_audit",
            max_steps=8,
        )
    )
    link2 = svc.link_investigation(inc.id, inv2_out["investigation_id"])
    assert link2["newly_linked"] is True
    updated_bundle = svc.get_incident_bundle(inc.id)
    assert len(updated_bundle["investigations"]) == 2


def test_pdf_and_json_report_exports_security_redaction_dedup_and_missing_evidence(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify ReportLab PDF & JSON 17-section structure, redaction, path security, and dedup."""
    inv_id = _create_completed_ml_investigation(isolated_context, tmp_path)
    inc = isolated_context.incident_service.create_from_investigation(
        IncidentFromInvestigationRequest(investigation_id=inv_id)
    )["incident"]
    isolated_context.incident_service.add_note(
        inc.id,
        IncidentNoteRequest(
            note_type="conclusion",
            author="Audit Analyst",
            content="Reviewed ML scores; password=leak_token_88 redacted.",
        ),
    )

    rep_svc = isolated_context.report_service

    # 1. Export JSON report & verify all 17 structured sections + redaction + SHA-256
    json_res = rep_svc.export_report(inc.id, "JSON")
    json_path = Path(json_res["file_path"])
    assert json_path.exists() and json_res["duplicate_reused"] is False
    assert ReportService.verify_report_file_sha256(json_path, json_res["sha256_hash"]) is True
    raw_json = json_path.read_text(encoding="utf-8")
    assert "secret_abc_99" not in raw_json
    assert "leak_token_88" not in raw_json
    parsed = json.loads(raw_json)
    expected_sections = {
        "report_metadata",
        "aegis_system",
        "incident_overview",
        "classification_and_severity",
        "incident_status_and_history",
        "associated_investigations",
        "detection_summary",
        "ml_model_and_predictions",
        "agent_findings",
        "evidence_inventory",
        "correlated_entities",
        "investigation_timeline",
        "threat_intelligence_results",
        "verified_facts_and_uncertainty",
        "missing_evidence_and_limitations",
        "analyst_notes_and_conclusions",
        "defensive_recommendations",
        "integrity_metadata",
    }
    assert expected_sections.issubset(parsed.keys())
    assert parsed["defensive_recommendations"]["auto_executed"] is False
    assert parsed["classification_and_severity"]["confirmation_state"] == "Suspected"

    # 2. Export ReportLab PDF & verify %PDF binary header + SHA-256 integrity
    pdf_res = rep_svc.export_report(inc.id, "PDF")
    pdf_path = Path(pdf_res["file_path"])
    assert pdf_path.exists()
    pdf_bytes = pdf_path.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-") and len(pdf_bytes) > 1500
    assert ReportService.verify_report_file_sha256(pdf_path, pdf_res["sha256_hash"]) is True

    # 3. Duplicate export protection reuses identical completed report unless force_regenerate=True
    reused_json = rep_svc.export_report(inc.id, "JSON", force_regenerate=False)
    assert reused_json["duplicate_reused"] is True
    assert reused_json["report_id"] == json_res["report_id"]

    forced_json = rep_svc.export_report(inc.id, "JSON", force_regenerate=True)
    assert forced_json["duplicate_reused"] is False
    assert forced_json["report_id"] != json_res["report_id"]
    assert Path(forced_json["file_path"]).exists()

    # 4. Path traversal protection rejects slashes / '..'
    with pytest.raises(ReportGenerationError, match="Security policy blocked"):
        rep_svc.export_report(inc.id, "PDF", custom_filename="../../escape_outside")
    with pytest.raises(ReportGenerationError, match="Security policy blocked"):
        rep_svc.export_report(inc.id, "JSON", custom_filename="sub/dir/report")

    # 5. Missing evidence honest labeling on manual empty incident
    empty_inc = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(title="Empty Telemetry Case", severity="Low")
    )
    empty_json = rep_svc.export_report(empty_inc.id, "JSON")
    empty_data = json.loads(Path(empty_json["file_path"]).read_text(encoding="utf-8"))
    assert any(
        "Unavailable" in gap for gap in empty_data["missing_evidence_and_limitations"]
    )
    assert "Unverified / Unavailable" in empty_data["threat_intelligence_results"]["status_note"]


def test_phase7_sqlite_migration_report_cancellation_and_recovery(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify Phase 6->7 SQLite migration preserves data and crashed/cancelled reports recover."""
    # 1. Pre-Phase-7 SQLite migration test
    legacy_db = tmp_path / "legacy_p6.db"
    conn = sqlite3.connect(legacy_db)
    conn.execute(
        "CREATE TABLE system_events (id INTEGER PRIMARY KEY, level VARCHAR(16), "
        "source VARCHAR(64), title VARCHAR(160), detail TEXT, is_demo BOOLEAN NOT NULL DEFAULT 0)"
    )
    conn.execute(
        "CREATE TABLE investigations (id INTEGER PRIMARY KEY, investigation_uid VARCHAR(36), "
        "title VARCHAR(200), status VARCHAR(24))"
    )
    conn.execute(
        "INSERT INTO investigations (id, investigation_uid, title, status) "
        "VALUES (1, 'inv_legacy_p6', 'Preserved P6 Case', 'completed')"
    )
    conn.commit()
    conn.close()

    migrated = DatabaseManager(legacy_db)
    migrated.initialize(workspace_name="Migrate P7", app_version="0.7.0")
    try:
        with migrated.engine.connect() as sa_conn:
            tbls = {
                row[0]
                for row in sa_conn.execute(
                    text("SELECT name FROM sqlite_master WHERE type='table'")
                ).fetchall()
            }
            assert {
                "incidents",
                "incident_evidence",
                "incident_notes",
                "incident_history",
                "incident_reports",
            }.issubset(tbls)
            assert (
                sa_conn.execute(text("SELECT COUNT(*) FROM investigations")).scalar_one() == 1
            )
    finally:
        migrated.dispose()

    # 2. Pre-cancelled report export + interrupted report recovery
    inc = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(title="Cancel & Crash Audit")
    )
    ev = Event()
    ev.set()
    with pytest.raises(WorkerCancelledError):
        isolated_context.report_service.export_report(inc.id, "PDF", cancel_event=ev)

    crashed_rep = isolated_context.database.create_incident_report(
        incident_id=inc.id,
        job_id=None,
        report_format="JSON",
        content_digest="abc",
    )
    recovered = isolated_context.database.recover_interrupted_runs()
    assert recovered["incident_reports"] >= 1
    fixed = isolated_context.database.get_incident_report(crashed_rep.id)
    assert fixed is not None and fixed.status == "failed"

    with pytest.raises(IncidentError):
        isolated_context.incident_service.get_incident_bundle(999999)


def test_phase7_ui_investigation_handoff_and_incident_reports_page(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """InvestigationLabPage hands off incidents cleanly & IncidentReportsPage exports PDF/JSON."""
    inv_id = _create_completed_ml_investigation(isolated_context, tmp_path)

    window = MainWindow(isolated_context)
    try:
        window.resize(1080, 680)
        assert window.navigate_to("investigation_lab") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, InvestigationLabPage)
        assert lab._selected_investigation_id == inv_id

        # Create Suspected incident directly from Investigation Lab UI
        lab._on_create_incident_clicked()
        qapp.processEvents()
        assert "Suspected" in lab._incident_handoff_lbl.text()

        # Navigate to functional Incident Reports page (no longer placeholder!)
        assert window.navigate_to("incident_reports") is True
        page = window.stack.currentWidget()
        assert isinstance(page, IncidentReportsPage)
        page.reload_incidents(select_latest=True)
        qapp.processEvents()
        assert page._incident_table.rowCount() == 1
        assert page._evidence_table.rowCount() >= 1

        # Add analyst note & update status via UI
        page._note_content_edit.setText("UI analyst verification note")
        page._on_add_note_clicked()
        page._edit_status.setCurrentText("Contained")
        page._edit_reason.setText("UI containment verified")
        page._on_save_lifecycle_clicked()
        qapp.processEvents()
        assert page._notes_table.rowCount() == 1
        assert page._history_table.rowCount() >= 2

        # Export PDF asynchronously using background QThread worker
        loop = QEventLoop()
        done = {"ok": False, "err": None}
        page.incidents_updated.connect(lambda: (done.update(ok=True), loop.quit()))
        page._start_export("PDF")
        if page._active_worker is not None:
            page._active_worker.failed.connect(lambda e: (done.update(err=e), loop.quit()))
        QTimer.singleShot(10_000, loop.quit)
        if not done["ok"]:
            loop.exec()
        qapp.processEvents()

        assert done["err"] is None and done["ok"] is True
        assert page._reports_table.rowCount() == 1
        assert "PDF" in page._reports_table.item(0, 2).text()

        # Cancellation guard on ReportExportWorker cleanly exits
        coord = WorkerCoordinator()
        inc_id = isolated_context.incident_service.list_incidents(limit=1)[0].id
        w = ReportExportWorker(
            isolated_context.report_service, incident_id=inc_id, report_format="JSON"
        )
        w.request_cancel()
        c_loop = QEventLoop()
        c_state = {"cancelled": False}
        w.cancelled.connect(lambda _m: (c_state.update(cancelled=True), c_loop.quit()))
        th = coord.start_worker(w)
        th.finished.connect(c_loop.quit)
        QTimer.singleShot(5_000, c_loop.quit)
        if not c_state["cancelled"]:
            c_loop.exec()
        coord.shutdown()
        coord.deleteLater()
        assert c_state["cancelled"] is True
    finally:
        window.close()
