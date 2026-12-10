"""Top workstation header displaying page context, runtime health, and controls."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QPushButton, QSizePolicy, QVBoxLayout

from app.ui.components.status_badge import StatusBadge
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS


class TopHeader(QFrame):
    """Workstation header bar with page metadata, status indicators, and quick actions."""

    notifications_clicked = Signal()
    settings_clicked = Signal()

    def __init__(self, workspace_name: str, operator_name: str, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("TopHeader")
        self.setFixedHeight(60)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(18, 8, 18, 8)
        layout.setSpacing(12)

        # Page title + subtitle
        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        self._page_title = QLabel("Command Center")
        self._page_title.setObjectName("PageTitle")
        self._page_subtitle = QLabel("Workstation overview and local telemetry")
        self._page_subtitle.setObjectName("PageSubtitle")
        self._page_subtitle.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        title_col.addWidget(self._page_title)
        title_col.addWidget(self._page_subtitle)
        layout.addLayout(title_col, 1)

        # System & AI Engine status pills
        self._app_status_badge = StatusBadge("APP: ONLINE", "active")
        self._app_status_badge.setToolTip("Desktop application shell & SQLite store status")
        layout.addWidget(self._app_status_badge)

        self._ai_status_badge = StatusBadge("AI: STANDBY · P2+", "standby")
        self._ai_status_badge.setToolTip(
            "Local LLM & LangGraph agent orchestration are inactive in Phase 1"
        )
        layout.addWidget(self._ai_status_badge)

        # Notification area button
        self._notif_btn = QPushButton(" Alerts (0)")
        self._notif_btn.setObjectName("HeaderIconButton")
        self._notif_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._notif_btn.setIcon(render_svg_icon("bell", COLORS["text_secondary"], size=15))
        self._notif_btn.setIconSize(QSize(15, 15))
        self._notif_btn.setToolTip("View workstation notifications")
        self._notif_btn.clicked.connect(self.notifications_clicked.emit)
        layout.addWidget(self._notif_btn)

        # Settings quick access
        self._settings_btn = QPushButton(" Settings")
        self._settings_btn.setObjectName("HeaderIconButton")
        self._settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._settings_btn.setIcon(render_svg_icon("settings", COLORS["text_secondary"], size=15))
        self._settings_btn.setIconSize(QSize(15, 15))
        self._settings_btn.setToolTip("Open Settings")
        self._settings_btn.clicked.connect(self.settings_clicked.emit)
        layout.addWidget(self._settings_btn)

        # Local workspace / operator indicator
        workspace_pill = QFrame()
        workspace_pill.setStyleSheet(
            f"background-color: {COLORS['bg_surface']};"
            f"border: 1px solid {COLORS['border_subtle']};"
            "border-radius: 4px;"
        )
        ws_layout = QHBoxLayout(workspace_pill)
        ws_layout.setContentsMargins(10, 4, 10, 4)
        ws_layout.setSpacing(6)

        user_icon = QLabel()
        user_icon.setPixmap(render_svg_icon("user", COLORS["accent_blue"], size=14).pixmap(14, 14))
        ws_layout.addWidget(user_icon)

        self._workspace_lbl = QLabel(f"{operator_name} · {workspace_name}")
        self._workspace_lbl.setStyleSheet(
            f"font-size: 11px; font-weight: 600; color: {COLORS['text_secondary']};"
        )
        ws_layout.addWidget(self._workspace_lbl)
        layout.addWidget(workspace_pill)

    def set_page_info(self, title: str, subtitle: str) -> None:
        """Update active page title and subtitle in the top header."""
        self._page_title.setText(title)
        self._page_subtitle.setText(subtitle)

    def update_status(self, *, db_connected: bool, ai_state: str) -> None:
        """Update runtime status badges."""
        if db_connected:
            self._app_status_badge.set_state("APP: ONLINE", "active")
        else:
            self._app_status_badge.set_state("APP: DB ERROR", "error")
        self._ai_status_badge.set_state(f"AI: {ai_state}", "standby")
