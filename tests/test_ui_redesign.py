"""Tests for the Apple-inspired AEGIS desktop UI design system and dashboard."""

from __future__ import annotations

import pyqtgraph as pg

from app.core.application import ApplicationContext
from app.incidents.schemas import IncidentCreateRequest
from app.orchestration.schemas import InvestigationRequest
from app.ui.components.chart_theme import style_plot_widget
from app.ui.main_window import MainWindow
from app.ui.pages.command_center import CommandCenterPage
from app.ui.themes.dark_theme import COLORS, build_dark_stylesheet


def test_design_system_stylesheet_and_chart_theme(qapp) -> None:
    """Verify Apple-inspired design tokens, segmented tabs, and chart theming."""
    qss = build_dark_stylesheet()
    assert COLORS["bg_window"] == "#090C10"
    assert "#090C10" in qss
    assert "#10B981" in qss
    assert "QFrame#HeaderStrip" in qss
    assert "QPushButton#PrimaryButton" in qss
    assert "QPushButton#DangerButton" in qss
    assert "QTabBar::tab:selected" in qss

    plot = pg.PlotWidget()
    style_plot_widget(plot, title="Test Telemetry", y_label="Count", x_label="Time")
    assert plot.minimumHeight() == 200
    plot.close()


def test_redesigned_dashboard_real_telemetry_and_navigation(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """CommandCenterPage must display real DB counts for investigations, incidents, and alerts."""
    isolated_context.orchestration_service.run_investigation(
        InvestigationRequest(
            title="UI Redesign Test Investigation",
            request_type="log_audit",
            use_llm=False,
        )
    )
    isolated_context.incident_service.create_manual_incident(
        IncidentCreateRequest(
            title="UI Redesign Test Incident",
            description="Created to verify live dashboard case visibility.",
            category="Network Anomaly",
            severity="High",
            confirmation_state="Suspected",
            assigned_analyst="SOC Analyst",
        )
    )

    window = MainWindow(isolated_context)
    try:
        window.resize(1440, 900)
        qapp.processEvents()

        cc = window.stack.currentWidget()
        assert isinstance(cc, CommandCenterPage)
        assert cc._inv_table.rowCount() >= 1
        assert cc._inc_table.rowCount() >= 1
        assert cc._activity_table.rowCount() >= 1
        assert "1 OPEN CASE" in cc._metric_cards["threat_detection"]._value_label.text()
        assert "Alerts (1)" in window.top_header._notif_btn.text()

        # Verify toast displays cleanly on notification trigger
        window.top_header.notifications_clicked.emit()
        qapp.processEvents()
        assert window.toast.isVisibleTo(window)
        assert "Open Incidents: 1" in window.toast._body.text()
        window.toast.dismiss()
        assert not window.toast.isVisibleTo(window)

        # Verify dashboard quick navigation trigger switches active route
        cc.open_module_requested.emit("incident_reports")
        qapp.processEvents()
        assert window.current_module_key() == "incident_reports"
    finally:
        window.close()
