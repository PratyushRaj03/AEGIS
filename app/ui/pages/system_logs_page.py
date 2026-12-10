"""Local rotating application log viewer page."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
)

from app.services.system_status import SystemStatusService, SystemStatusSnapshot
from app.ui.components.section_panel import SectionPanel
from app.ui.pages.base_page import BasePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS


class SystemLogsPage(BasePage):
    """Displays real structured entries from AEGIS's local rotating log file."""

    def __init__(self, status_service: SystemStatusService, parent=None) -> None:
        super().__init__(parent)
        self._status_service = status_service
        self._raw_lines: list[str] = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 18)
        layout.setSpacing(12)

        panel = SectionPanel(
            "Local Rotating Application Logs",
            badge_text="LIVE · FILE",
            badge_variant="live",
        )

        controls = QHBoxLayout()
        controls.setSpacing(10)

        self._file_label = QLabel("Log file: initializing...")
        self._file_label.setObjectName("MonoText")
        controls.addWidget(self._file_label, 1)

        filter_lbl = QLabel("Level:")
        filter_lbl.setObjectName("MutedText")
        controls.addWidget(filter_lbl)

        self._level_filter = QComboBox()
        self._level_filter.addItems(["ALL", "INFO", "WARNING", "ERROR", "DEBUG"])
        self._level_filter.currentTextChanged.connect(self._apply_filter)
        controls.addWidget(self._level_filter)

        refresh_btn = QPushButton(" Reload Logs")
        refresh_btn.setObjectName("ActionButton")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setIcon(render_svg_icon("refresh", COLORS["text_primary"], size=14))
        refresh_btn.setIconSize(QSize(14, 14))
        refresh_btn.clicked.connect(self.reload_from_disk)
        controls.addWidget(refresh_btn)

        panel.body_layout.addLayout(controls)

        self._viewer = QPlainTextEdit()
        self._viewer.setObjectName("LogViewer")
        self._viewer.setReadOnly(True)
        self._viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        panel.body_layout.addWidget(self._viewer, 1)

        layout.addWidget(panel, 1)

    def reload_from_disk(self) -> None:
        """Reload log tail from disk and re-apply the active level filter."""
        self._raw_lines = self._status_service.read_recent_log_lines(max_lines=250)
        self._apply_filter(self._level_filter.currentText())

    def _apply_filter(self, level: str) -> None:
        if level == "ALL":
            filtered = self._raw_lines
        else:
            token = f"| {level:<8} |"
            filtered = [line for line in self._raw_lines if token in line]
        self._viewer.setPlainText("\n".join(filtered) if filtered else "No matching log entries.")

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Update log metadata header and reload visible lines."""
        self._file_label.setText(
            f"{snapshot.log_file_path}  ({snapshot.log_size_kb:.2f} KB)"
        )
        self.reload_from_disk()
