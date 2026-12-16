"""Floating frosted Liquid Glass workstation header bar."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtGui import QPainter, QPaintEvent
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QSizePolicy, QVBoxLayout

from app.ui.components.glass import GlassIconButton, paint_glass_surface
from app.ui.components.status_badge import GlassBadge
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS


class TopHeader(QFrame):
    """Floating glass header bar displaying page title, SQLite/AI posture, and quick triggers."""

    notifications_clicked = Signal()
    settings_clicked = Signal()

    def __init__(self, workspace_name: str, operator_name: str, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("TopHeader")
        self.setMinimumHeight(64)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 8, 16, 8)
        layout.setSpacing(8)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self._page_title = QLabel("Command Center")
        self._page_title.setObjectName("PageTitle")
        self._page_subtitle = QLabel("Workstation overview and local telemetry")
        self._page_subtitle.setObjectName("PageSubtitle")
        self._page_subtitle.setWordWrap(True)
        self._page_subtitle.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        title_col.addWidget(self._page_title)
        title_col.addWidget(self._page_subtitle)
        layout.addLayout(title_col, 1)

        self._app_status_badge = GlassBadge("SQLITE: ONLINE", "active")
        self._app_status_badge.setToolTip("SQLite WAL database store health")
        layout.addWidget(self._app_status_badge)

        self._ai_status_badge = GlassBadge("AI: READY", "info")
        self._ai_status_badge.setToolTip("Six defensive agents & LangGraph orchestration")
        layout.addWidget(self._ai_status_badge)

        self._notif_btn = GlassIconButton(
            "bell", tooltip="View workstation alerts", text=" Alerts (0)"
        )
        self._notif_btn.clicked.connect(self.notifications_clicked.emit)
        layout.addWidget(self._notif_btn)

        self._settings_btn = GlassIconButton(
            "settings", tooltip="Open Settings", text=" Settings"
        )
        self._settings_btn.clicked.connect(self.settings_clicked.emit)
        layout.addWidget(self._settings_btn)

        workspace_pill = QFrame()
        workspace_pill.setStyleSheet(
            "background-color: rgba(255, 255, 255, 0.045);"
            "border: 1px solid rgba(255, 255, 255, 0.09);"
            "border-radius: 10px;"
        )
        ws_layout = QHBoxLayout(workspace_pill)
        ws_layout.setContentsMargins(10, 5, 10, 5)
        ws_layout.setSpacing(6)

        user_icon = QLabel()
        user_icon.setPixmap(render_svg_icon("user", COLORS["accent_cyan"], size=14).pixmap(14, 14))
        ws_layout.addWidget(user_icon)

        self._workspace_lbl = QLabel(f"{operator_name} · {workspace_name}")
        self._workspace_lbl.setStyleSheet(
            f"font-size: 11px; font-weight: 600; color: {COLORS['text_secondary']};"
        )
        ws_layout.addWidget(self._workspace_lbl)
        layout.addWidget(workspace_pill)

    def paintEvent(self, event: QPaintEvent) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        paint_glass_surface(self, painter, radius=16.0, highlight_alpha=24)

    def set_page_info(self, title: str, subtitle: str) -> None:
        """Update active page title and subtitle cleanly."""
        self._page_title.setText(title)
        self._page_subtitle.setText(subtitle)

    def update_status(
        self, *, db_connected: bool, ai_state: str, open_incidents: int = 0
    ) -> None:
        """Update SQLite status, AI readiness badge, and open incident alert count."""
        if db_connected:
            self._app_status_badge.set_state("SQLITE: ONLINE", "active")
        else:
            self._app_status_badge.set_state("SQLITE: ERROR", "error")
        self._ai_status_badge.set_state(
            f"AI: {ai_state}", "info" if ai_state.upper() == "READY" else "standby"
        )
        self._notif_btn.setText(f" Alerts ({open_incidents})")
        bell_color = COLORS["accent_amber"] if open_incidents > 0 else COLORS["text_secondary"]
        self._notif_btn.setIcon(render_svg_icon("bell", bell_color, size=15))
