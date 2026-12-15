"""Workstation settings and configuration inspection page."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.config.settings import AppSettings
from app.services.system_status import SystemStatusSnapshot
from app.ui.components.section_panel import SectionPanel
from app.ui.components.status_badge import StatusBadge
from app.ui.pages.base_page import BasePage


class SettingsPage(BasePage):
    """Read-only configuration, runtime paths, and AI endpoint posture view."""

    about_requested = Signal()

    def __init__(self, settings: AppSettings, parent=None) -> None:
        super().__init__(parent)
        self._settings = settings

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        outer.addWidget(scroll)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(20, 18, 20, 20)
        layout.setSpacing(14)
        scroll.setWidget(container)

        # Runtime configuration table
        cfg_panel = SectionPanel(
            "Validated Workstation Configuration (Redacted)",
            badge_text="PYDANTIC · READ-ONLY",
            badge_variant="live",
        )
        self._config_table = QTableWidget(0, 2)
        self._config_table.setHorizontalHeaderLabels(["Setting Key", "Active Value"])
        self._config_table.verticalHeader().setVisible(False)
        self._config_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._config_table.setMinimumHeight(260)
        c_header = self._config_table.horizontalHeader()
        c_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        c_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        cfg_panel.body_layout.addWidget(self._config_table)
        layout.addWidget(cfg_panel)

        # AI & Orchestration endpoints
        ai_panel = SectionPanel(
            "Local AI & Orchestration Configuration",
            badge_text="ACTIVE / CONFIGURABLE",
            badge_variant="info",
        )
        ai_table = QTableWidget(3, 3)
        ai_table.setHorizontalHeaderLabels(["Service", "Configured Target", "Current Mode"])
        ai_table.verticalHeader().setVisible(False)
        ai_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        ai_table.setMinimumHeight(136)
        ai_table.setMaximumHeight(160)
        ai_table.setItem(0, 0, QTableWidgetItem("Ollama Local LLM Runtime"))
        ai_table.setItem(0, 1, QTableWidgetItem(self._settings.ollama_base_url))
        ai_table.setItem(0, 2, QTableWidgetItem("OPTIONAL (Deterministic Fallback Active)"))
        ai_table.setItem(1, 0, QTableWidgetItem("LangGraph Multi-Agent Engine"))
        ai_table.setItem(1, 1, QTableWidgetItem("In-Process StateGraph"))
        ai_table.setItem(1, 2, QTableWidgetItem("ACTIVE (6 Defensive Agents)"))
        ai_table.setItem(2, 0, QTableWidgetItem("Configured AI Bridge URL"))
        ai_table.setItem(2, 1, QTableWidgetItem(self._settings.ai_service_url))
        ai_table.setItem(2, 2, QTableWidgetItem("STANDBY (Local In-Process Mode)"))
        a_header = ai_table.horizontalHeader()
        a_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        a_header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        a_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        ai_panel.body_layout.addWidget(ai_table)
        layout.addWidget(ai_panel)

        # Footer action row
        footer = QHBoxLayout()
        footer.addWidget(StatusBadge("SECRETS NEVER EXPOSED IN UI OR LOGS", "info"))
        footer.addStretch(1)

        about_btn = QPushButton("About AEGIS")
        about_btn.setObjectName("PrimaryButton")
        about_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        about_btn.clicked.connect(self.about_requested.emit)
        footer.addWidget(about_btn)

        layout.addLayout(footer)
        layout.addStretch(1)

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Render safe configuration keys and runtime storage paths."""
        rows: list[tuple[str, str]] = [
            (key, str(value)) for key, value in self._settings.safe_summary().items()
        ]
        rows.extend(
            [
                ("resolved_database_path", snapshot.database_path),
                ("database_connected", str(snapshot.database_connected)),
                ("resolved_log_file", snapshot.log_file_path),
                ("python_runtime", snapshot.python_version),
                ("host_platform", snapshot.os_summary),
            ]
        )

        self._config_table.setRowCount(len(rows))
        for idx, (k, v) in enumerate(rows):
            self._config_table.setItem(idx, 0, QTableWidgetItem(k))
            self._config_table.setItem(idx, 1, QTableWidgetItem(v))
