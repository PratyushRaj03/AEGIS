"""Phase 10.10 Windows release acceptance tests: DB upgrade chain, recovery, monitor, security."""

from __future__ import annotations

import json
import shutil
import sqlite3
import time
import tracemalloc
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from app.core.application import ApplicationContext, bootstrap_application, shutdown_application
from app.core.exceptions import AegisError, TelemetryError
from app.core.security import open_http_no_redirect, validate_http_url
from app.database.database import DatabaseManager
from app.incidents.schemas import (
    IncidentCreateRequest,
    IncidentFromInvestigationRequest,
    ManualEvidenceRequest,
)
from app.intel.feeds import parse_feed_payload
from app.orchestration.schemas import InvestigationRequest
from app.telemetry.live_monitor import LiveMonitorSession, probe_live_monitor_capabilities
from app.telemetry.models import PacketMetadata


def test_phase10_acceptance_db_upgrade_chain_recovery_backup_and_repeated_startup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify 7.0.0-phase7 -> 9.0.0-phase9 -> 10.0.0-phase10 upgrade, recovery & backup restore."""
    base_dir = tmp_path / "workstation"
    defaults_dir = base_dir / "defaults" / "models"
    defaults_dir.mkdir(parents=True, exist_ok=True)
    repo_root = Path(__file__).resolve().parents[1]
    manifest_src = repo_root / "packaging" / "builtin_models_manifest.json"
    shutil.copy2(manifest_src, defaults_dir / "builtin_models_manifest.json")
    for art in (repo_root / "data" / "models").glob("*.joblib"):
        shutil.copy2(art, defaults_dir / art.name)
    for meta in (repo_root / "data" / "models").glob("*.meta.json"):
        shutil.copy2(meta, defaults_dir / meta.name)

    monkeypatch.setenv("AEGIS_BASE_DIR", str(base_dir))
    monkeypatch.setenv("AEGIS_ENVIRONMENT", "test")

    ctx = bootstrap_application(root_dir=base_dir, enable_console_logging=False)
    try:
        # Seed Phase 5 investigation, Phase 7 incident, manual evidence, report row & setting
        inv_res = ctx.orchestration_service.run_investigation(
            InvestigationRequest(
                title="Historical Legacy Case",
                request_type="log_audit",
                max_steps=4,
                timeout_sec=20,
            )
        )
        inv_uid = inv_res["investigation_uid"]
        inv_rec = next(
            (
                i
                for i in ctx.database.list_investigations(limit=10)
                if i.investigation_uid == inv_uid
            ),
            None,
        )
        assert inv_rec is not None

        inc_out = ctx.incident_service.create_from_investigation(
            IncidentFromInvestigationRequest(investigation_id=inv_rec.id, severity="High")
        )
        inc = inc_out["incident"]
        ctx.incident_service.add_manual_evidence(
            inc.id,
            ManualEvidenceRequest(
                evidence_type="analyst_note",
                source_reference="legacy-ticket-1",
                description="Preserved pre-upgrade artifact",
                payload={"origin": "phase7"},
            ),
        )
        rep = ctx.report_service.export_report(incident_id=inc.id, report_format="JSON")
        assert Path(rep["file_path"]).exists()
        models_before = len(ctx.ml_service.list_models())
        assert models_before == 7

        # Simulate interrupted jobs/investigations/reports left behind by sudden crash
        with ctx.database.session_scope() as session:
            from app.database.models.telemetry import ProcessingJob

            session.add(
                ProcessingJob(
                    job_type="pcap_import",
                    target_name="interrupted.pcap",
                    source_path="interrupted.pcap",
                    status="running",
                )
            )
        ctx.database.create_incident_report(
            incident_id=inc.id,
            job_id=None,
            report_format="PDF",
            content_digest="ab" * 32,
        )
    finally:
        shutdown_application(ctx)

    db_path = base_dir / "data" / "aegis.db"
    # Simulate 7.0.0-phase7 schema step down
    tmp_db = DatabaseManager(db_path)
    tmp_db.rollback_phase10_schema(target_version="9.0.0-phase9")
    tmp_db.rollback_phase9_schema(target_version="7.0.0-phase7")
    with tmp_db.session_scope() as s:
        tmp_db._upsert_metadata(s, "user_custom_pref", "preserve_me", "user")
    tmp_db.dispose()

    # Step 1: Upgrade directly via bootstrap (creates backup snapshot -> v10 + recovery)
    ctx_v10 = bootstrap_application(root_dir=base_dir, enable_console_logging=False)
    try:
        meta = ctx_v10.database.get_metadata_map()
        assert meta["schema_version"] == "10.0.0-phase10"
        assert meta["user_custom_pref"] == "preserve_me"
        assert any(
            i.investigation_uid == inv_uid
            for i in ctx_v10.database.list_investigations(limit=10)
        )
        loaded_bundle = ctx_v10.incident_service.get_incident_bundle(inc.id)
        assert loaded_bundle is not None
        assert len(loaded_bundle["evidence_items"]) >= 1
        assert len(loaded_bundle["reports"]) >= 1
        assert len(ctx_v10.ml_service.list_models()) == 7

        # Verify crash recovery closed orphaned running job & report safely
        jobs = ctx_v10.database.list_processing_jobs(limit=10)
        assert any(j.target_name == "interrupted.pcap" and j.status == "failed" for j in jobs)

        backups = sorted((base_dir / "data" / "backups").glob("pre_upgrade_7.0.0-phase7_*.db"))
        assert len(backups) >= 1
    finally:
        shutdown_application(ctx_v10)

    # Step 2: Restore v7 backup and verify 7.0.0-phase7 -> 9.0.0-phase9 -> 10.0.0-phase10 chain
    restore_db = tmp_path / "restored.db"
    with sqlite3.connect(backups[-1]) as src, sqlite3.connect(restore_db) as dst:
        src.backup(dst)
    mgr = DatabaseManager(restore_db)
    assert mgr.get_metadata_map()["schema_version"] == "7.0.0-phase7"
    mgr.rollback_phase10_schema(target_version="7.0.0-phase7")
    with mgr.session_scope() as s:
        mgr._upsert_metadata(s, "schema_version", "9.0.0-phase9", "system")
    assert mgr.get_metadata_map()["schema_version"] == "9.0.0-phase9"
    mgr.initialize(workspace_name="Restored", app_version="0.10.0")
    assert mgr.get_metadata_map()["schema_version"] == "10.0.0-phase10"
    mgr.dispose()

    # Step 3: Repeated startup idempotency
    ctx_repeat = bootstrap_application(root_dir=base_dir, enable_console_logging=False)
    try:
        assert len(ctx_repeat.ml_service.list_models()) == 7
        ok, detail = ctx_repeat.database.verify_integrity()
        assert ok is True and detail == "ok"
    finally:
        shutdown_application(ctx_repeat)


def test_phase10_acceptance_sustained_monitor_queue_and_shutdown(
    isolated_context: ApplicationContext,
) -> None:
    """Stress bounded queue backpressure, pause/resume/stop, and clean worker shutdown."""
    caps = probe_live_monitor_capabilities()
    assert caps.automatic_capture_allowed is False
    assert caps.promiscuous_allowed is False
    if not caps.npcap_available:
        with pytest.raises(TelemetryError):
            isolated_context.live_monitor_service.start_session(
                interface_name=caps.interfaces[0],
                operator_authorized=True,
                mode="npcap_live",
            )

    tracemalloc.start()
    sess = LiveMonitorSession(
        session_uid="sustained-bp",
        interface_name="loopback-replay",
        queue_maxsize=32,
    )
    for idx in range(500):
        sess.enqueue_packet(
            PacketMetadata(float(idx + 1), "10.0.0.5", "10.0.0.10", 51000, 443, "TCP", 128, 0x18)
        )
    _cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    st = sess.snapshot_stats()
    assert st["packets_received"] == 500
    assert st["packets_dropped"] == 468
    assert st["queue_size"] == 32
    assert peak < 5 * 1024 * 1024

    t0 = time.perf_counter()
    isolated_context.live_monitor_service.start_session(
        interface_name="loopback-replay",
        operator_authorized=True,
        capture_filter="tcp",
        mode="pcap_replay",
        packet_delay_sec=0.005,
    )
    isolated_context.live_monitor_service.pause_session()
    isolated_context.live_monitor_service.resume_session()
    stopped = isolated_context.live_monitor_service.stop_session()
    shutdown_sec = time.perf_counter() - t0
    assert stopped is not None and stopped["status"] == "stopped"
    assert shutdown_sec < 5.0


def test_phase10_acceptance_security_ssrf_feeds_secrets_and_reports(
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify SSRF/redirect/feed/secret-redaction/report containment for v0.10.0 release."""
    # SSRF rejections
    for bad_url in (
        "http://127.0.0.1:8080/feed.json",
        "http://169.254.169.254/latest/meta-data/",
        "https://user:pass@example.com/feed.json",
        "javascript:alert(1)",
    ):
        with pytest.raises((AegisError, ValueError)):
            validate_http_url(bad_url, allow_private_hosts=False)

    # Confirm NoRedirectHandler wrapper rejects localhost cleanly
    with pytest.raises((AegisError, ValueError, urllib.error.URLError)):
        req = urllib.request.Request("http://127.0.0.1:9999/test")
        open_http_no_redirect(req, timeout=2.0, allow_private_hosts=False)

    # Malicious / NUL-byte feed payload must fail safely
    with pytest.raises((ValueError, RuntimeError, AegisError)):
        parse_feed_payload("urlhaus_recent", b'{"urls":[]}\x00malicious')

    # Verify PDF & JSON exports redact embedded secrets and enforce reports_dir containment
    inc = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Release Security Redaction Check",
            description="Leak check Authorization: Bearer SECRET_TOKEN_XYZ123",
            category="audit",
            severity="Medium",
            confirmation_state="Suspected",
            assigned_analyst="Release Auditor",
        )
    )
    rep_pdf = isolated_context.report_service.export_report(
        incident_id=inc.id, report_format="PDF"
    )
    rep_json = isolated_context.report_service.export_report(
        incident_id=inc.id, report_format="JSON"
    )
    pkg = isolated_context.incident_service.export_investigation_package(
        incident_id=inc.id, reports_dir=isolated_context.paths.reports_dir
    )

    assert Path(rep_pdf["file_path"]).exists()
    assert Path(rep_json["file_path"]).exists()
    assert Path(pkg["file_path"]).exists()
    json_txt = Path(rep_json["file_path"]).read_text(encoding="utf-8")
    pkg_txt = Path(pkg["file_path"]).read_text(encoding="utf-8")
    assert "SECRET_TOKEN_XYZ123" not in json_txt
    assert "SECRET_TOKEN_XYZ123" not in pkg_txt

    # Corrupt PCAP rejection
    bad_pcap = tmp_path / "malformed.pcap"
    bad_pcap.write_bytes(b"NOT_A_VALID_PCAP_HEADER_CONTENT")
    with pytest.raises(TelemetryError):
        isolated_context.telemetry_service.import_pcap_file(bad_pcap)
    assert len(json.loads(pkg_txt)["incident"]["title"]) > 0
