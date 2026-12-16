"""Tests for AEGIS Liquid Glass design system components, transitions, and accessibility."""

from __future__ import annotations

import os

import pyqtgraph as pg
from PySide6.QtCore import Qt

from app.core.application import ApplicationContext
from app.services.system_status import ModuleDescriptor
from app.ui.components import (
    GlassBadge,
    GlassButton,
    GlassCard,
    GlassDialog,
    GlassIconButton,
    GlassInput,
    GlassNotification,
    GlassPanel,
    GlassSearchBar,
    GlassSidebar,
    GlassTabBar,
    GlassTable,
    GlassToggle,
    apply_glass_tabs,
    style_plot_widget,
)
from app.ui.dialogs.about_dialog import AboutDialog
from app.ui.main_window import AnimatedPageStack, MainWindow, _LiquidGlassCanvas
from app.ui.pages.settings_page import SettingsPage
from app.ui.themes.dark_theme import (
    COLORS,
    RADII,
    apply_windows_dark_frame,
    build_dark_palette,
    build_dark_stylesheet,
    prefers_reduced_motion,
)


def test_liquid_glass_design_system_components_and_tokens(qapp) -> None:
    """Instantiate and verify all 13 Glass* components and centralized Liquid Glass tokens."""
    assert COLORS["bg_window"] == "#090C10"
    assert COLORS["accent_emerald"] == "#10B981"
    assert RADII["panel"] >= 14

    qss = build_dark_stylesheet()
    palette = build_dark_palette()
    assert "#090C10" in qss
    assert "#10B981" in qss
    assert "GlassPanel" in qss
    assert "GlassCard" in qss
    assert "GlassSearchBar" in qss
    assert palette.color(palette.ColorRole.Window).name().upper() == "#090C10"

    panel = GlassPanel("Threat Overview", badge_text="LIVE", badge_variant="live")
    btn_primary = GlassButton("Run", variant="primary", icon_name="agents")
    btn_danger = GlassButton("Cancel", variant="danger", icon_name="cancel")
    icon_btn = GlassIconButton("settings", tooltip="Settings")
    card = GlassCard("Flows", "42", "Active capture", state="active", clickable=True)
    inp = GlassInput("Target IP...", text="192.0.2.10")
    search = GlassSearchBar("Search indicators...")
    tab_bar = GlassTabBar()
    tab_bar.addTab("Alpha")
    badge = GlassBadge("VALIDATED", "live")
    toggle = GlassToggle("Reduced Motion", checked=False)
    table = GlassTable(1, 2, headers=["Col A", "Col B"])
    dlg = GlassDialog("Inspect Artifact", subtitle="Verification details")
    toast = GlassNotification()

    panel.add_widget(btn_primary)
    panel.add_widget(btn_danger)
    panel.add_widget(icon_btn)
    panel.add_widget(card)
    panel.add_widget(inp)
    panel.add_widget(search)
    panel.add_widget(tab_bar)
    panel.add_widget(badge)
    panel.add_widget(toggle)
    panel.add_widget(table)

    assert btn_primary.objectName() == "PrimaryButton"
    assert btn_danger.objectName() == "DangerButton"
    assert icon_btn.objectName() == "GlassIconButton"
    assert search.objectName() == "GlassSearchBar"
    assert search.isClearButtonEnabled() is True
    assert table.columnCount() == 2
    assert dlg.body_layout is not None

    # Test GlassToggle state transitions & strong focus policy
    assert toggle.focusPolicy() == Qt.FocusPolicy.StrongFocus
    events: list[bool] = []
    toggle.toggled.connect(events.append)
    toggle.setChecked(True)
    assert toggle.isChecked() is True
    assert events == [True]

    # Verify sidebar & chart styling
    mods = (
        ModuleDescriptor(
            key="command_center",
            title="Command Center",
            nav_label="Command Center",
            subtitle="Overview",
            planned_phase="Phase 1",
            implemented=True,
            status_badge="LIVE",
            description="Primary view",
            planned_capabilities=("Metrics",),
            future_stack=("PySide6",),
        ),
    )
    sidebar = GlassSidebar(mods, app_version="0.7.0", phase_label="Phase 7")
    assert sidebar.module_keys() == ["command_center"]

    plot = pg.PlotWidget()
    style_plot_widget(plot, title="Glass Chart", y_label="Count")
    assert plot.minimumHeight() == 200
    plot.close()

    # Check helpers cleanup
    dlg.close()
    toast.close()
    panel.close()
    sidebar.close()


def test_about_dialog_and_tab_bar_helper(qapp) -> None:
    """Verify GlassDialog subclass AboutDialog and apply_glass_tabs helper."""
    dlg = AboutDialog(version="0.7.0", phase_label="Phase 7 — Incident Investigation & Reporting")
    assert isinstance(dlg, GlassDialog)
    assert dlg.windowTitle() == "About AEGIS"
    dlg.close()

    from PySide6.QtWidgets import QTabWidget, QWidget

    tw = QTabWidget()
    apply_glass_tabs(tw)
    tw.addTab(QWidget(), "First")
    tw.addTab(QWidget(), "Second")
    assert isinstance(tw.tabBar(), GlassTabBar)
    assert tw.count() == 2
    tw.close()


def test_reduced_motion_preference_and_animated_stack(
    qapp,
    isolated_context: ApplicationContext,
    monkeypatch,
) -> None:
    """Verify AEGIS_REDUCED_MOTION, SettingsPage GlassToggle, and AnimatedPageStack."""
    monkeypatch.setenv("AEGIS_REDUCED_MOTION", "1")
    assert prefers_reduced_motion(isolated_context.settings) is True

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("AEGIS_REDUCED_MOTION", "0")
    assert prefers_reduced_motion(isolated_context.settings) is True

    monkeypatch.delenv("QT_QPA_PLATFORM", raising=False)
    monkeypatch.setenv("AEGIS_REDUCED_MOTION", "0")
    assert prefers_reduced_motion(isolated_context.settings) is False

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")

    window = MainWindow(isolated_context)
    try:
        assert isinstance(window.centralWidget(), _LiquidGlassCanvas)
        assert isinstance(window.stack, AnimatedPageStack)
        apply_windows_dark_frame(window)

        assert window.navigate_to("settings") is True
        settings_page = window.stack.currentWidget()
        assert isinstance(settings_page, SettingsPage)

        settings_page._reduced_motion_toggle.setChecked(False)
        qapp.processEvents()
        assert os.environ.get("AEGIS_REDUCED_MOTION") == "0"
        assert window.stack._reduced_motion is False

        settings_page._reduced_motion_toggle.setChecked(True)
        qapp.processEvents()
        assert os.environ.get("AEGIS_REDUCED_MOTION") == "1"
        assert window.stack._reduced_motion is True
    finally:
        monkeypatch.delenv("AEGIS_REDUCED_MOTION", raising=False)
        window.close()


def test_all_ten_pages_responsive_at_hd_and_laptop_resolutions(
    qapp,
    isolated_context: ApplicationContext,
) -> None:
    """Navigate every route at 1280x720 and 1440x900 verifying zero errors or broken stacks."""
    window = MainWindow(isolated_context)
    try:
        for w, h in ((1280, 720), (1440, 900)):
            window.resize(w, h)
            qapp.processEvents()
            for mod in isolated_context.status_service.list_modules():
                assert window.navigate_to(mod.key) is True
                qapp.processEvents()
                page = window.stack.currentWidget()
                assert page is not None
                assert window.width() >= w
                assert window.height() >= h
    finally:
        window.close()
