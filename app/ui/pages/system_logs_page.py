"""Local rotating application log viewer page with search, timestamp, and auto-refresh."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QSize, Qt, QTimer
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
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
        self._display_cleared = False

        self._auto_refresh_timer = QTimer(self)
        self._auto_refresh_timer.setInterval(2000)
        self._auto_refresh_timer.timeout.connect(self.reload_from_disk)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 20)
        layout.setSpacing(14)

        panel = SectionPanel(
            "Local Rotating Application Logs",
            badge_text="LIVE · FILE",
            badge_variant="live",
        )

        # Primary info & action bar
        top_controls = QHBoxLayout()
        top_controls.setSpacing(10)

        self._file_label = QLabel("Log file: initializing...")
        self._file_label.setObjectName("MonoText")
        top_controls.addWidget(self._file_label, 1)

        self._auto_refresh_cb = QCheckBox("Auto-Refresh")
        self._auto_refresh_cb.setToolTip("Poll rotating log file every 2 seconds")
        self._auto_refresh_cb.toggled.connect(self._toggle_auto_refresh)
        top_controls.addWidget(self._auto_refresh_cb)

        clear_btn = QPushButton("Clear Display")
        clear_btn.setObjectName("ActionButton")
        clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_btn.setToolTip("Clear visible log buffer without deleting logs/aegis.log")
        clear_btn.clicked.connect(self.clear_display)
        top_controls.addWidget(clear_btn)

        refresh_btn = QPushButton(" Refresh")
        refresh_btn.setObjectName("ActionButton")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setIcon(render_svg_icon("refresh", COLORS["text_primary"], size=14))
        refresh_btn.setIconSize(QSize(14, 14))
        refresh_btn.clicked.connect(self.reload_from_disk)
        top_controls.addWidget(refresh_btn)

        panel.body_layout.addLayout(top_controls)

        # Filter bar: search, level, timestamp
        filter_controls = QHBoxLayout()
        filter_controls.setSpacing(10)

        self._search_input = QLineEdit()
        self._search_input.setPlaceholderText("Search log message or module...")
        self._search_input.textChanged.connect(self._apply_filters)
        filter_controls.addWidget(self._search_input, 2)

        self._timestamp_input = QLineEdit()
        self._timestamp_input.setPlaceholderText("Timestamp prefix (e.g. 2026-12-11 18:)")
        self._timestamp_input.textChanged.connect(self._apply_filters)
        filter_controls.addWidget(self._timestamp_input, 1)

        self._time_preset = QComboBox()
        self._time_preset.addItems(["All Time", "Today"])
        self._time_preset.currentTextChanged.connect(self._apply_time_preset)
        filter_controls.addWidget(self._time_preset)

        level_lbl = QLabel("Level:")
        level_lbl.setObjectName("MutedText")
        filter_controls.addWidget(level_lbl)

        self._level_filter = QComboBox()
        self._level_filter.addItems(["ALL", "INFO", "WARNING", "ERROR", "DEBUG"])
        self._level_filter.currentTextChanged.connect(self._apply_filters)
        filter_controls.addWidget(self._level_filter)

        clear_flt_btn = QPushButton("Clear Filters")
        clear_flt_btn.setObjectName("ActionButton")
        clear_flt_btn.clicked.connect(self._clear_log_filters)
        filter_controls.addWidget(clear_flt_btn)

        panel.body_layout.addLayout(filter_controls)

        self._viewer = QPlainTextEdit()
        self._viewer.setObjectName("LogViewer")
        self._viewer.setReadOnly(True)
        self._viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        panel.body_layout.addWidget(self._viewer, 1)

        layout.addWidget(panel, 1)

    def _toggle_auto_refresh(self, enabled: bool) -> None:
        if enabled:
            self._auto_refresh_timer.start()
        else:
            self._auto_refresh_timer.stop()

    def _apply_time_preset(self, preset: str) -> None:
        if preset == "Today":
            self._timestamp_input.setText(datetime.now().strftime("%Y-%m-%d"))
        else:
            self._timestamp_input.clear()

    def _clear_log_filters(self) -> None:
        self._search_input.clear()
        self._timestamp_input.clear()
        self._time_preset.setCurrentIndex(0)
        self._level_filter.setCurrentIndex(0)
        self._apply_filters()

    def clear_display(self) -> None:
        """Clear the viewer widget only; never alters or deletes the log file on disk."""
        self._display_cleared = True
        self._viewer.clear()

    def set_search_text(self, text: str) -> None:
        """Set search filter programmatically."""
        self._search_input.setText(text)

    def reload_from_disk(self) -> None:
        """Reload log tail from disk and re-apply all active filters."""
        self._display_cleared = False
        self._raw_lines = self._status_service.read_recent_log_lines(max_lines=400)
        self._apply_filters()

    def _apply_filters(self) -> None:
        if self._display_cleared:
            return
        level = self._level_filter.currentText()
        query = self._search_input.text().strip().lower()
        ts_prefix = self._timestamp_input.text().strip()

        filtered = self._raw_lines
        if level != "ALL":
            token = f"| {level:<8} |"
            filtered = [line for line in filtered if token in line]
        if ts_prefix:
            filtered = [
                line
                for line in filtered
                if line.startswith(ts_prefix) or ts_prefix in line[:22]
            ]
        if query:
            filtered = [line for line in filtered if query in line.lower()]

        self._viewer.setPlainText(
            "\n".join(filtered) if filtered else "No matching log entries."
        )

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Update log metadata header and reload visible lines."""
        self._file_label.setText(
            f"{snapshot.log_file_path}  ({snapshot.log_size_kb:.2f} KB)"
        )
        self.reload_from_disk()
