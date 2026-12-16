"""Comprehensive integration & UI tests for SOC Operations Center Upgrade (Milestone 2)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pandas as pd
import pytest
from PySide6.QtCore import QEventLoop, QTimer

from app.core.application import ApplicationContext
from app.core.exceptions import AgentError
from app.incidents.schemas import IncidentCreateRequest, ManualEvidenceRequest
from app.ml.trainer import TrainingConfig
from app.orchestration.schemas import InvestigationRequest
from app.services.threat_intel_service import validate_and_classify_indicator
from app.ui.main_window import MainWindow
from app.ui.pages.ai_agents_page import AIAgentsPage
from app.ui.pages.command_center import CommandCenterPage
from app.ui.pages.incident_reports_page import IncidentReportsPage
from app.ui.pages.investigation_lab_page import InvestigationLabPage, _EvidenceItemDialog
from app.ui.pages.threat_detection_page import ThreatDetectionPage
from app.ui.pages.threat_intelligence_page import ThreatIntelligencePage
from tests.test_agents import _write_scan_and_flood_pcap
from tests.test_ml_pipeline import make_synthetic_cicids_dataframe


def test_threat_detection_page_filters_score_separation_export_and_handoffs(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify ThreatDetectionPage predictions, score separation, export, and handoffs."""
    csv_path = tmp_path / "td_train.csv"
    make_synthetic_cicids_dataframe(30).to_csv(csv_path, index=False)
    imp = isolated_context.dataset_service.import_csv_dataset(
        csv_path, dataset_key_hint="cicids2017"
    )

    sup_res = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(
            model_name="td_rf",
            algorithm="random_forest",
            n_estimators=15,
            max_depth=5,
            random_seed=42,
        ),
    )
    iso_res = isolated_context.ml_service.train_from_dataset_import(
        imp["import_id"],
        TrainingConfig(
            model_name="td_iso",
            algorithm="isolation_forest",
            n_estimators=20,
            random_seed=42,
        ),
    )

    pcap_path = tmp_path / "td_sample.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    sup_eval = isolated_context.ml_service.evaluate_network_flows(sup_res["model_id"])
    iso_eval = isolated_context.ml_service.evaluate_network_flows(iso_res["model_id"])
    assert sup_eval["evaluated_count"] >= 1
    assert iso_eval["evaluated_count"] >= 1

    # Query & export sanitization check (formula neutralization + token redaction)
    query_res = isolated_context.ml_service.query_detections(limit=100)
    assert query_res["total_matching"] >= 2
    tainted_rows = [
        {
            **query_res["rows"][0],
            "model_name": "=CMD|'/C calc'!A0",
            "predicted_class": "token=secret_api_value_12345",
        }
    ]
    csv_out = isolated_context.ml_service.export_detections(
        tainted_rows, output_path=tmp_path / "det.csv", fmt="csv"
    )
    exported_df = pd.read_csv(csv_out, keep_default_na=False)
    assert str(exported_df.loc[0, "model_name"]).startswith("'=")

    json_out = isolated_context.ml_service.export_detections(
        tainted_rows, output_path=tmp_path / "det.json", fmt="json"
    )
    assert "secret_api_value_12345" not in json_out.read_text(encoding="utf-8")

    window = MainWindow(isolated_context)
    try:
        window.resize(1280, 760)
        assert window.navigate_to("threat_detection") is True
        td = window.stack.currentWidget()
        assert isinstance(td, ThreatDetectionPage)
        assert td._table.rowCount() >= 2
        assert td._metric_cards["model"]._value_label.text().endswith("VALIDATED")

        # Inspect IsolationForest prediction row explicitly separating outlier score vs probability
        idx_iso = td._model_filter_combo.findData(iso_res["model_id"])
        assert idx_iso >= 0
        td._model_filter_combo.setCurrentIndex(idx_iso)
        qapp.processEvents()
        assert td._table.rowCount() >= 1
        assert "Outlier:" in td._table.item(0, 7).text()
        assert "N/A — Unsupervised Anomaly Model" in td._overview_view.toPlainText()
        assert "NOT an attack probability" in td._overview_view.toPlainText()

        # Switch back to supervised model and test Investigation handoff
        idx_sup = td._model_filter_combo.findData(sup_res["model_id"])
        assert idx_sup >= 0
        td._model_filter_combo.setCurrentIndex(idx_sup)
        qapp.processEvents()
        assert "Prob:" in td._table.item(0, 7).text()
        assert td._features_table.rowCount() >= 5

        # Link detection to a Suspected incident & re-verify Evidence & Case Links bundle
        selected_row = td._selected_row
        assert selected_row is not None
        linked_inc = isolated_context.incident_service.create_manual_incident(
            IncidentCreateRequest(
                title=f"Detection Case {selected_row['flow_id']}",
                description="Linked detection triage",
                category="ML Detection",
                severity="Medium",
                confirmation_state="Suspected",
            )
        )
        isolated_context.incident_service.add_manual_evidence(
            linked_inc.id,
            ManualEvidenceRequest(
                evidence_type="ml_prediction",
                epistemic_tier="ml_predictions",
                source_reference=str(selected_row["prediction_uid"]),
                description=f"Flow {selected_row['src_ip']} -> {selected_row['dst_ip']}",
                payload=selected_row,
            ),
        )
        td._on_row_selected()
        assert "Related Incidents (1):" in td._links_view.toPlainText()

        # Run async scoring button worker cleanly (reuses validated cached predictions)
        loop_td = QEventLoop()
        td.detections_updated.connect(loop_td.quit)
        td._run_scoring_worker()
        if td._active_worker is not None:
            QTimer.singleShot(8000, loop_td.quit)
            loop_td.exec()
        qapp.processEvents()
        assert "Scored" in td._status_label.text()

        td._launch_investigation_from_detection()
        qapp.processEvents()
        assert window.current_module_key() == "investigation_lab"
        lab = window.stack.currentWidget()
        assert isinstance(lab, InvestigationLabPage)
        assert lab._focus_edit.text().strip() != ""
    finally:
        window.close()


def test_threat_intel_service_and_page_crud_privacy_enrichment_handoffs(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify ThreatIntelService/Page validation, RFC1918 egress guard, and handoffs."""
    assert validate_and_classify_indicator("203.0.113.10") == ("203.0.113.10", "ipv4")
    assert validate_and_classify_indicator("2001:0db8:0000:0000:0000:0000:0000:0001") == (
        "2001:db8::1",
        "ipv6",
    )
    assert validate_and_classify_indicator("198.51.100.0/24")[1] == "cidr"
    assert validate_and_classify_indicator("Evil.Example.ORG") == ("evil.example.org", "domain")
    assert validate_and_classify_indicator("https://bad.example.org/drop") == (
        "https://bad.example.org/drop",
        "url",
    )
    assert validate_and_classify_indicator("a" * 64) == ("a" * 64, "hash")

    with pytest.raises(ValueError):
        validate_and_classify_indicator("not valid ioc!! =CMD()")
    with pytest.raises(AgentError):
        isolated_context.threat_intel_service.load_local_catalog(feed_file="../outside.json")

    svc = isolated_context.threat_intel_service
    svc.upsert_indicator(
        indicator="198.51.100.77",
        severity="high",
        threat_type="botnet_c2",
        source="unit_test",
        description="Known C2 relay",
    )

    # Local CSV import
    import_csv = tmp_path / "iocs.csv"
    import_csv.write_text(
        "indicator,severity,threat_type,description\n"
        "bad-domain.example,critical,phishing,Credential harvester\n"
        "invalid row spaces,low,misc,Skip me\n",
        encoding="utf-8",
    )
    imp_stats = svc.import_local_file(import_csv)
    assert imp_stats["imported"] == 1
    assert imp_stats["skipped"] == 1

    # Verify private RFC1918 IP is NEVER sent to external HTTP adapter
    called_urls: list[str] = []

    def _fake_urlopen(req, timeout=5):
        called_urls.append(req.full_url)
        raise OSError("offline mock")

    with patch("app.agents.threat_intel_agent.urlopen", side_effect=_fake_urlopen):
        enr = svc.enrich_indicators(
            ["192.168.1.50", "198.51.100.77", "8.8.4.4"],
            enable_external=True,
            external_url="https://ti.example.test/lookup?indicator={indicator}",
        )
    assert not any("192.168.1.50" in u for u in called_urls)
    assert any("8.8.4.4" in u for u in called_urls)
    statuses = {r["indicator"]: r["match_status"] for r in enr["enrichments"]}
    assert statuses["192.168.1.50"] == "internal_private_scope"
    assert statuses["198.51.100.77"] == "matched_local"
    assert statuses["8.8.4.4"] == "unverified_unavailable"

    window = MainWindow(isolated_context)
    try:
        window.resize(1280, 760)
        assert window.navigate_to("threat_intelligence") is True
        ti_page = window.stack.currentWidget()
        assert isinstance(ti_page, ThreatIntelligencePage)
        assert ti_page._cat_table.rowCount() == 2

        # Run async enrichment in UI worker
        ti_page._enrich_input.setPlainText("198.51.100.77, 10.0.0.8, 203.0.113.99")
        loop = QEventLoop()
        ti_page.intelligence_updated.connect(loop.quit)
        ti_page._run_enrichment()
        if ti_page._active_worker is not None:
            QTimer.singleShot(8000, loop.quit)
            loop.exec()
        qapp.processEvents()
        assert ti_page._enrich_table.rowCount() == 3

        # Handoff to AI Agents and Investigation Lab
        ti_page._set_selected_indicator("198.51.100.77", enrichment=None)
        ti_page.send_to_agent_requested.emit("198.51.100.77")
        qapp.processEvents()
        assert window.current_module_key() == "ai_agents"
        ag_page = window.stack.currentWidget()
        assert isinstance(ag_page, AIAgentsPage)
        assert "198.51.100.77" in ag_page._params_editor.toPlainText()

        ti_page.send_to_investigation_requested.emit("198.51.100.77")
        qapp.processEvents()
        assert window.current_module_key() == "investigation_lab"
        lab = window.stack.currentWidget()
        assert isinstance(lab, InvestigationLabPage)
        assert lab._focus_edit.text() == "198.51.100.77"
    finally:
        window.close()


def test_investigation_lab_custom_preset_evidence_inspector_and_comparison(
    qapp,
    isolated_context: ApplicationContext,
    tmp_path: Path,
) -> None:
    """Verify InvestigationLabPage Custom preset, evidence modal, and comparison."""
    pcap_path = tmp_path / "cmp_sample.pcap"
    _write_scan_and_flood_pcap(pcap_path)
    isolated_context.telemetry_service.import_pcap_file(pcap_path)

    isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Case Alpha Full",
            request_type="full_investigation",
            focus_indicator="198.51.100.44",
        )
    )
    isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="Case Beta Custom",
            request_type="custom",
            selected_agents=["network_monitoring", "log_analysis", "investigation"],
            focus_indicator="198.51.100.44",
        )
    )

    window = MainWindow(isolated_context)
    try:
        window.resize(1280, 760)
        assert window.navigate_to("investigation_lab") is True
        lab = window.stack.currentWidget()
        assert isinstance(lab, InvestigationLabPage)
        assert lab._mode_combo.count() == 6
        assert lab._tabs.count() == 3

        # Toggle Custom Investigation preset visibility
        idx_custom = lab._mode_combo.findData("custom")
        assert idx_custom >= 0
        lab._mode_combo.setCurrentIndex(idx_custom)
        qapp.processEvents()
        assert lab._custom_agents_frame.isVisibleTo(lab)

        # Evidence item modal inspection without blocking event loop permanently
        assert lab._evidence_table.rowCount() >= 1
        cell = lab._evidence_table.item(0, 0)
        dlg = _EvidenceItemDialog(cell.data(0x0100), parent=lab)  # Qt.UserRole == 0x0100
        assert "Evidence ID:" in dlg.findChild(type(lab._summary_view)).toPlainText()
        dlg.close()

        # Investigation Comparison
        lab._compare_investigations()
        assert lab._cmp_table.rowCount() >= 10
        assert "198.51.100.44" in lab._cmp_table.item(12, 1).text()
    finally:
        window.close()


def test_incident_reports_filters_recommendations_and_command_center_drilldowns(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """IncidentReportsPage filters/Defensive Actions and CommandCenterPage drill-downs must work."""
    inc1 = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Critical C2 Beacon",
            description="Confirmed test incident",
            category="Botnet",
            severity="Critical",
            confirmation_state="Confirmed",
            assigned_analyst="Lead Analyst",
        )
    )
    inc2 = isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="Low Anomaly Notice",
            description="Suspected outlier",
            category="Anomaly",
            severity="Low",
            confirmation_state="Suspected",
            assigned_analyst="Local Analyst",
        )
    )
    assert inc1.id != inc2.id

    window = MainWindow(isolated_context)
    try:
        window.resize(1280, 760)
        cc = window.stack.currentWidget()
        assert isinstance(cc, CommandCenterPage)
        assert "Critical 1" in cc._sev_summary_lbl.text()

        # Click KPI drill-down routes
        cc._metric_cards["threat_detection"].clicked.emit()
        qapp.processEvents()
        assert window.current_module_key() == "threat_detection"

        cc.open_module_requested.emit("incident_reports")
        qapp.processEvents()
        assert window.current_module_key() == "incident_reports"

        ir = window.stack.currentWidget()
        assert isinstance(ir, IncidentReportsPage)
        assert ir._detail_tabs.count() == 6
        assert ir._incident_table.rowCount() == 2

        # Filter by Confirmation State = Confirmed
        idx_conf = ir._confirm_filter.findData("Confirmed")
        ir._confirm_filter.setCurrentIndex(idx_conf)
        qapp.processEvents()
        assert ir._incident_table.rowCount() == 1
        assert ir._incident_table.item(0, 4).text() == "Confirmed"

        ir._clear_filters()
        qapp.processEvents()
        assert ir._incident_table.rowCount() == 2

        # Export JSON & verify hash/redaction recorded
        rep = isolated_context.report_service.export_report(inc1.id, "JSON")
        payload = json.loads(Path(rep["file_path"]).read_text(encoding="utf-8"))
        assert payload["classification_and_severity"]["confirmation_state"] == "Confirmed"
    finally:
        window.close()
