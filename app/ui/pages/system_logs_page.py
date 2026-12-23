"""Local rotating application log viewer page with Liquid Glass controls."""

from __future__ import annotations

from datetime import datetime

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QVBoxLayout,
)

from app.services.live_monitor_service import LiveMonitorService
from app.services.system_status import SystemStatusService, SystemStatusSnapshot
from app.ui.components.glass import (
    GlassButton,
    GlassInput,
    GlassSearchBar,
    GlassToggle,
)
from app.ui.components.section_panel import GlassPanel
from app.ui.pages.base_page import BasePage


class SystemLogsPage(BasePage):
    """Displays real structured entries from AEGIS's local rotating log file."""

    def __init__(
        self,
        status_service: SystemStatusService,
        live_monitor_service: LiveMonitorService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._status_service = status_service
        self._live_monitor = live_monitor_service
        self._raw_lines: list[str] = []
        self._display_cleared = False

        self._auto_refresh_timer = QTimer(self)
        self._auto_refresh_timer.setInterval(2000)
        self._auto_refresh_timer.timeout.connect(self.reload_from_disk)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 16)
        layout.setSpacing(12)

        panel = GlassPanel(
            "Local Rotating Application Logs",
            badge_text="LIVE · FILE",
            badge_variant="live",
        )

        # Primary info & action bar
        top_controls = QHBoxLayout()
        top_controls.setSpacing(10)

        self._file_label = QLabel("Log file: initializing...")
        self._file_label.setObjectName("MonoText")
        self._file_label.setWordWrap(True)
        top_controls.addWidget(self._file_label, 1)

        self._auto_refresh_cb = GlassToggle("Auto-Refresh")
        self._auto_refresh_cb.setToolTip("Poll rotating log file every 2 seconds")
        self._auto_refresh_cb.toggled.connect(self._toggle_auto_refresh)
        top_controls.addWidget(self._auto_refresh_cb)

        clear_btn = GlassButton("Clear Display", variant="secondary", icon_name="trash")
        clear_btn.setToolTip("Clear visible log buffer without deleting logs/aegis.log")
        clear_btn.clicked.connect(self.clear_display)
        top_controls.addWidget(clear_btn)

        refresh_btn = GlassButton("Refresh", variant="primary", icon_name="refresh")
        refresh_btn.clicked.connect(self.reload_from_disk)
        top_controls.addWidget(refresh_btn)

        panel.body_layout.addLayout(top_controls)

        # Filter bar: search, timestamp, level
        filter_controls = QHBoxLayout()
        filter_controls.setSpacing(10)

        self._search_input = GlassSearchBar("Search log message or module...")
        self._search_input.textChanged.connect(self._apply_filters)
        filter_controls.addWidget(self._search_input, 2)

        self._timestamp_input = GlassInput("Timestamp prefix (e.g. 2026-12-16 14:)")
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

        panel.body_layout.addLayout(filter_controls)

        diag_row = QHBoxLayout()
        diag_row.setSpacing(8)
        self._capture_diag_label = QLabel(
            "Capture Diagnostics: click Probe Npcap to inspect driver."
        )
        self._capture_diag_label.setObjectName("MonoText")
        self._capture_diag_label.setWordWrap(True)
        diag_row.addWidget(self._capture_diag_label, 1)

        probe_btn = GlassButton("Probe Capture Driver", variant="secondary", icon_name="network")
        probe_btn.clicked.connect(self._run_capture_diagnostics)
        diag_row.addWidget(probe_btn)

        mon_flt_btn = GlassButton("Filter Capture Logs", variant="secondary")
        mon_flt_btn.clicked.connect(lambda: self.set_search_text("live_monitor"))
        diag_row.addWidget(mon_flt_btn)
        panel.body_layout.addLayout(diag_row)

        self._viewer = QPlainTextEdit()
        self._viewer.setObjectName("LogViewer")
        self._viewer.setReadOnly(True)
        self._viewer.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        panel.body_layout.addWidget(self._viewer, 1)

        layout.addWidget(panel, 1)

    def _run_capture_diagnostics(self) -> None:
        if self._live_monitor is None:
            self._capture_diag_label.setText("Capture Diagnostics: LiveMonitorService unavailable.")
            return
        diag = self._live_monitor.get_diagnostics_summary()
        active = diag.get("active_session") or {}
        err = diag.get("last_error") or "None"
        self._capture_diag_label.setText(
            f"Npcap Ready={diag['npcap_available']} · Service={diag['npcap_service_state']} · "
            f"Scapy pcap={diag['scapy_use_pcap']} · Adapters={diag['adapters_count']} · "
            f"Active={active.get('status', 'idle')} · Last Error={err}"
        )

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
                line for line in filtered if line.startswith(ts_prefix) or ts_prefix in line[:22]
            ]
        if query:
            filtered = [line for line in filtered if query in line.lower()]

        self._viewer.setPlainText("\n".join(filtered) if filtered else "No matching log entries.")

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Update log metadata header and reload visible lines."""
        self._file_label.setText(f"{snapshot.log_file_path}  ({snapshot.log_size_kb:.2f} KB)")
        self.reload_from_disk()
