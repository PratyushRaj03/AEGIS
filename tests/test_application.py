"""Integration tests for AEGIS bootstrap, PySide6 MainWindow, navigation, and theme."""

from __future__ import annotations

from app.core.application import ApplicationContext
from app.ui.main_window import MainWindow
from app.ui.pages.ai_agents_page import AIAgentsPage
from app.ui.pages.command_center import CommandCenterPage
from app.ui.pages.incident_reports_page import IncidentReportsPage
from app.ui.pages.investigation_lab_page import InvestigationLabPage
from app.ui.pages.model_laboratory_page import ModelLaboratoryPage
from app.ui.pages.module_placeholder import ModulePlaceholderPage
from app.ui.pages.network_monitor_page import NetworkMonitorPage
from app.ui.pages.settings_page import SettingsPage
from app.ui.pages.system_logs_page import SystemLogsPage
from app.ui.pages.threat_detection_page import ThreatDetectionPage
from app.ui.pages.threat_intelligence_page import ThreatIntelligencePage

EXPECTED_MODULES = (
    "command_center",
    "network_monitor",
    "threat_detection",
    "investigation_lab",
    "threat_intelligence",
    "ai_agents",
    "incident_reports",
    "model_laboratory",
    "system_logs",
    "settings",
)


def test_bootstrap_builds_valid_snapshot(isolated_context: ApplicationContext) -> None:
    """Bootstrap must populate database, log file, and valid system status snapshot."""
    snapshot = isolated_context.status_service.build_snapshot()
    assert snapshot.database_connected is True
    assert isolated_context.log_file.exists()
    assert len(snapshot.recent_activity) >= 1
    assert snapshot.recent_activity[0].is_demo is False


def test_main_window_navigation_all_ten_modules(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Every required sidebar navigation item must switch pages and update header state."""
    window = MainWindow(isolated_context)
    try:
        assert window.page_count() == len(EXPECTED_MODULES)
        assert window.sidebar.module_keys() == list(EXPECTED_MODULES)
        assert window.current_module_key() == "command_center"
        assert isinstance(window.stack.currentWidget(), CommandCenterPage)

        for key in EXPECTED_MODULES:
            assert window.navigate_to(key) is True
            assert window.current_module_key() == key
            expected_title = isolated_context.status_service.get_module(key).title
            assert window.top_header._page_title.text() == expected_title

            current_widget = window.stack.currentWidget()
            if key == "command_center":
                assert isinstance(current_widget, CommandCenterPage)
            elif key == "network_monitor":
                assert isinstance(current_widget, NetworkMonitorPage)
            elif key == "threat_detection":
                assert isinstance(current_widget, ThreatDetectionPage)
            elif key == "investigation_lab":
                assert isinstance(current_widget, InvestigationLabPage)
            elif key == "threat_intelligence":
                assert isinstance(current_widget, ThreatIntelligencePage)
            elif key == "ai_agents":
                assert isinstance(current_widget, AIAgentsPage)
            elif key == "incident_reports":
                assert isinstance(current_widget, IncidentReportsPage)
            elif key == "model_laboratory":
                assert isinstance(current_widget, ModelLaboratoryPage)
            elif key == "system_logs":
                assert isinstance(current_widget, SystemLogsPage)
            elif key == "settings":
                assert isinstance(current_widget, SettingsPage)
            else:
                assert isinstance(current_widget, ModulePlaceholderPage)

        assert window.navigate_to("nonexistent_module") is False
    finally:
        window.close()


def test_main_window_resizing_and_dark_theme(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Main window must honor minimum dimensions, resizing, and dark QSS styling."""
    window = MainWindow(isolated_context)
    try:
        assert window.minimumWidth() == isolated_context.settings.min_window_width
        assert window.minimumHeight() == isolated_context.settings.min_window_height

        window.resize(1120, 700)
        qapp.processEvents()
        assert window.width() >= 1120
        assert window.height() >= 700

        window.resize(1440, 900)
        qapp.processEvents()
        assert window.width() >= 1440
        assert window.height() >= 900

        stylesheet = qapp.styleSheet()
        assert "#090C10" in stylesheet
        assert "#10B981" in stylesheet
    finally:
        window.close()


def test_run_desktop_app_diagnostic_shows_toast(
    qapp,
    isolated_context: ApplicationContext,
    monkeypatch,
) -> None:
    """Launching in --diagnostic mode must show the startup toast without TypeError."""
    import app.main as app_main

    captured: dict[str, object] = {}

    class _RecordingMainWindow(MainWindow):
        def __init__(self, context: ApplicationContext) -> None:
            super().__init__(context)
            captured["window"] = self

    monkeypatch.setattr(app_main, "MainWindow", _RecordingMainWindow)
    monkeypatch.setattr(app_main, "bootstrap_application", lambda **_kwargs: isolated_context)
    monkeypatch.setattr(app_main, "shutdown_application", lambda _ctx: None)
    monkeypatch.setattr(app_main, "apply_windows_dark_frame", lambda _win: None)
    monkeypatch.setattr(qapp, "exec", lambda: 0)

    exit_code = app_main.run_desktop_app(["--diagnostic"])
    assert exit_code == 0

    window = captured["window"]
    assert isinstance(window, MainWindow)
    try:
        assert window.toast._title.text() == "Diagnostic Mode Active"
        assert isolated_context.log_file.name in window.toast._body.text()
    finally:
        window.close()
