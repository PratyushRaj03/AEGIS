"""Network Monitor desktop page with PyQtGraph charts, Flow Explorer, and Dataset Lab."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pyqtgraph as pg
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QSplitter,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from app.config.logging_config import get_logger
from app.services.dataset_service import DatasetService
from app.services.live_monitor_service import LiveMonitorService
from app.services.ml_service import MLService
from app.services.system_status import SystemStatusSnapshot
from app.services.telemetry_service import TelemetryService
from app.ui.components.chart_theme import style_plot_widget
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.glass import (
    GlassButton,
    GlassInput,
    GlassSearchBar,
    GlassTable,
    GlassToggle,
    apply_glass_tabs,
)
from app.ui.components.metric_card import GlassCard
from app.ui.components.section_panel import GlassPanel
from app.ui.components.status_badge import GlassBadge
from app.ui.pages.base_page import BasePage
from app.ui.themes.dark_theme import COLORS
from app.workers.ingestion_workers import (
    DatasetImportWorker,
    PcapImportWorker,
    WorkerCoordinator,
)
from app.workers.ml_workers import MLInferenceWorker

logger = get_logger("ui.network_monitor")

pg.setConfigOptions(antialias=True)


def _format_bytes(num_bytes: int) -> str:
    value = float(num_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024.0 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024.0
    return f"{num_bytes} B"


class NetworkMonitorPage(BasePage):
    """Operational Phase 2 workspace for PCAP telemetry, charts, flows, and CSV datasets."""

    telemetry_updated = Signal()
    _live_stats_signal = Signal(dict)

    def __init__(
        self,
        telemetry_service: TelemetryService,
        dataset_service: DatasetService,
        worker_coordinator: WorkerCoordinator,
        ml_service: MLService | None = None,
        live_monitor_service: LiveMonitorService | None = None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._telemetry = telemetry_service
        self._datasets = dataset_service
        self._workers = worker_coordinator
        self._ml = ml_service
        self._live_monitor = live_monitor_service
        self._active_mon_uid: str | None = None
        self._adapter_labels: dict[str, str] = {}
        self._live_stats_signal.connect(self._apply_live_stats, Qt.ConnectionType.QueuedConnection)
        self._monitor_timer = QTimer(self)
        self._monitor_timer.setInterval(250)
        self._monitor_timer.timeout.connect(self._poll_live_monitor_stats)
        self._ml_model_ids: list[int] = []
        self._active_worker = None
        self._metric_cards: dict[str, GlassCard] = {}

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer.addWidget(scroll)

        container = QWidget()
        container.setMinimumWidth(0)
        self._root_layout = QVBoxLayout(container)
        self._root_layout.setContentsMargins(14, 10, 14, 16)
        self._root_layout.setSpacing(12)
        scroll.setWidget(container)

        self._build_import_toolbar()
        self._build_overview_cards()
        self._build_workspace_tabs()

    # ------------------------------------------------------------------
    # Toolbar & Progress Controls
    # ------------------------------------------------------------------

    def _build_import_toolbar(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        outer = QVBoxLayout(strip)
        outer.setContentsMargins(14, 10, 14, 10)
        outer.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(8)

        row1.addWidget(GlassBadge("OFFLINE PCAP · PRIVACY MODE", "info"))

        self._import_pcap_btn = GlassButton(
            "Import PCAP / PCAPNG", variant="primary", icon_name="network"
        )
        self._import_pcap_btn.clicked.connect(self._on_import_pcap_clicked)
        row1.addWidget(self._import_pcap_btn)

        self._dataset_mode_combo = QComboBox()
        self._dataset_mode_combo.addItems(["Auto-Detect", "CICIDS2017", "UNSW-NB15", "Custom CSV"])
        row1.addWidget(self._dataset_mode_combo)

        self._import_csv_btn = GlassButton(
            "Import CSV Dataset", variant="secondary", icon_name="upload"
        )
        self._import_csv_btn.clicked.connect(self._on_import_csv_clicked)
        row1.addWidget(self._import_csv_btn)

        self._cancel_btn = GlassButton("Cancel Job", variant="danger", icon_name="cancel")
        self._cancel_btn.setEnabled(False)
        self._cancel_btn.clicked.connect(self._on_cancel_clicked)
        row1.addWidget(self._cancel_btn)

        row1.addStretch(1)

        refresh_btn = GlassButton("Refresh", variant="secondary", icon_name="refresh")
        refresh_btn.clicked.connect(self.reload_all_views)
        row1.addWidget(refresh_btn)
        outer.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(10)
        self._job_status_label = QLabel(
            "Ready. Header-only PCAP ingestion and CSV inspection run on background workers."
        )
        self._job_status_label.setObjectName("MutedText")
        self._job_status_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        row2.addWidget(self._job_status_label, 1)

        self._progress_bar = QProgressBar()
        self._progress_bar.setValue(0)
        self._progress_bar.setFixedWidth(220)
        row2.addWidget(self._progress_bar)
        outer.addLayout(row2)

        self._error_banner = QLabel("")
        self._error_banner.setWordWrap(True)
        self._error_banner.setVisible(False)
        self._error_banner.setStyleSheet(
            f"background-color: {COLORS['accent_red_dim']};"
            f"color: {COLORS['accent_red']};"
            "border: 1px solid #642128;"
            "border-radius: 4px;"
            "padding: 6px 10px;"
            "font-size: 12px;"
        )
        outer.addWidget(self._error_banner)

        self._root_layout.addWidget(strip)

    # ------------------------------------------------------------------
    # Traffic Overview Cards
    # ------------------------------------------------------------------

    def _build_overview_cards(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(10)

        specs = (
            ("packets", "Total Packets", "0", "No capture imported", False),
            ("flows", "Total Flows", "0", "Bidirectional 5-tuple", False),
            ("bytes", "Total Bytes", "0 B", "Header wire length", False),
            ("tcp", "TCP Flows", "0", "Flag telemetry ready", False),
            ("udp", "UDP Flows", "0", "Connectionless flows", False),
            ("jobs", "Active Jobs", "0", "Background worker queue", False),
        )
        for idx, (key, title, val, detail, is_demo) in enumerate(specs):
            card = GlassCard(title, val, detail, state="planned", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, idx // 3, idx % 3)
        for c in range(3):
            grid.setColumnStretch(c, 1)

        self._root_layout.addLayout(grid)

    # ------------------------------------------------------------------
    # Workspace Tabs
    # ------------------------------------------------------------------

    def _build_workspace_tabs(self) -> None:
        self._tabs = QTabWidget()
        apply_glass_tabs(self._tabs)
        self._tabs.addTab(self._build_visualization_tab(), "Traffic Visualization")
        self._tabs.addTab(self._build_flow_explorer_tab(), "Flow Explorer")
        self._tabs.addTab(self._build_dataset_tab(), "Datasets / Import History")
        self._tabs.addTab(self._build_live_monitor_tab(), "Live Telemetry Monitor")
        self._root_layout.addWidget(self._tabs, 1)

    def _build_live_monitor_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        banner = QLabel(
            "Privacy Guardrail: Automatic background capture & promiscuous sniffing are DISABLED. "
            "Explicit analyst authorization is required before starting live NIC sniff or replay."
        )
        banner.setObjectName("MutedText")
        banner.setWordWrap(True)
        layout.addWidget(banner)

        row1 = QHBoxLayout()
        row1.setSpacing(8)
        self._mon_npcap_badge = GlassBadge("PROBING DRIVER", "standby")
        row1.addWidget(self._mon_npcap_badge)

        self._mon_auth_toggle = GlassToggle("Explicit Operator Authorization (Required)")
        row1.addWidget(self._mon_auth_toggle)

        self._mon_mode_combo = QComboBox()
        self._mon_mode_combo.addItem("Authorized Npcap Live Sniff", "npcap_live")
        self._mon_mode_combo.addItem("Controlled Loopback/PCAP Replay", "pcap_replay")
        self._mon_mode_combo.currentIndexChanged.connect(self._on_monitor_mode_changed)
        row1.addWidget(self._mon_mode_combo)

        self._mon_iface_combo = QComboBox()
        self._mon_iface_combo.currentIndexChanged.connect(self._on_monitor_iface_changed)
        row1.addWidget(self._mon_iface_combo, 1)

        self._mon_refresh_ifaces_btn = GlassButton(
            "Refresh Adapters", variant="secondary", icon_name="refresh"
        )
        self._mon_refresh_ifaces_btn.clicked.connect(self._refresh_live_monitor_panel)
        row1.addWidget(self._mon_refresh_ifaces_btn)

        self._mon_filter_edit = GlassInput("Optional safe BPF filter (e.g. tcp or port 443)...")
        row1.addWidget(self._mon_filter_edit, 1)
        layout.addLayout(row1)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self._mon_state_badge = GlassBadge("IDLE", "standby")
        btn_row.addWidget(self._mon_state_badge)

        self._mon_start_btn = GlassButton("Start Monitor", variant="primary", icon_name="play")
        self._mon_start_btn.clicked.connect(self._on_start_monitor_clicked)
        self._mon_pause_btn = GlassButton("Pause", variant="secondary")
        self._mon_pause_btn.clicked.connect(self._on_pause_monitor_clicked)
        self._mon_resume_btn = GlassButton("Resume", variant="secondary")
        self._mon_resume_btn.clicked.connect(self._on_resume_monitor_clicked)
        self._mon_stop_btn = GlassButton("Stop", variant="danger", icon_name="cancel")
        self._mon_stop_btn.clicked.connect(self._on_stop_monitor_clicked)
        btn_row.addWidget(self._mon_start_btn)
        btn_row.addWidget(self._mon_pause_btn)
        btn_row.addWidget(self._mon_resume_btn)
        btn_row.addWidget(self._mon_stop_btn)

        self._mon_live_lbl = QLabel(
            "Session: Idle · Packets: 0 · Dropped: 0 · Flows: 0 · Queue: 0/512"
        )
        self._mon_live_lbl.setObjectName("MonoText")
        self._mon_live_lbl.setWordWrap(True)
        btn_row.addWidget(self._mon_live_lbl, 1)
        layout.addLayout(btn_row)

        self._mon_error_lbl = QLabel("")
        self._mon_error_lbl.setWordWrap(True)
        self._mon_error_lbl.setVisible(False)
        self._mon_error_lbl.setStyleSheet(
            f"background-color: {COLORS['accent_red_dim']};"
            f"color: {COLORS['accent_red']};"
            "border: 1px solid #642128;"
            "border-radius: 6px;"
            "padding: 6px 10px;"
            "font-size: 12px;"
        )
        layout.addWidget(self._mon_error_lbl)

        self._mon_sessions_table = GlassTable(
            0,
            8,
            headers=[
                "Session UID",
                "Mode",
                "Adapter / Interface",
                "Filter",
                "Status",
                "Packets / Drops",
                "Flows",
                "Started / Detail",
            ],
        )
        hdr = self._mon_sessions_table.horizontalHeader()
        for col in (0, 1, 3, 4, 5, 6):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(7, QHeaderView.ResizeMode.ResizeToContents)
        layout.addWidget(self._mon_sessions_table, 1)

        self._apply_monitor_button_states("IDLE")
        self._refresh_live_monitor_panel()
        return tab

    def _on_monitor_mode_changed(self) -> None:
        self._on_monitor_iface_changed()

    def _on_monitor_iface_changed(self) -> None:
        dev_id = str(self._mon_iface_combo.currentData() or self._mon_iface_combo.currentText())
        self._mon_iface_combo.setToolTip(f"Device ID: {dev_id}")

    def _apply_monitor_button_states(self, state: str) -> None:
        s = state.upper()
        badge_map = {
            "IDLE": ("IDLE", "standby"),
            "INITIALIZED": ("IDLE", "standby"),
            "STARTING": ("STARTING", "info"),
            "RUNNING": ("RUNNING", "live"),
            "PAUSED": ("PAUSED", "standby"),
            "STOPPING": ("STOPPING", "info"),
            "STOPPED": ("STOPPED", "standby"),
            "FAILED": ("FAILED", "error"),
        }
        b_txt, b_var = badge_map.get(s, (s, "standby"))
        self._mon_state_badge.set_state(b_txt, b_var)

        can_start = s in {"IDLE", "INITIALIZED", "STOPPED", "FAILED"}
        self._mon_start_btn.setEnabled(can_start)
        self._mon_pause_btn.setEnabled(s == "RUNNING")
        self._mon_resume_btn.setEnabled(s == "PAUSED")
        self._mon_stop_btn.setEnabled(s in {"RUNNING", "PAUSED"})
        self._mon_mode_combo.setEnabled(can_start)
        self._mon_iface_combo.setEnabled(can_start)
        self._mon_refresh_ifaces_btn.setEnabled(can_start)
        self._mon_auth_toggle.setEnabled(can_start)
        self._mon_filter_edit.setEnabled(can_start)

    def _refresh_live_monitor_panel(self) -> None:
        if self._live_monitor is None:
            self._mon_npcap_badge.set_state("UNAVAILABLE", "standby")
            return
        caps = self._live_monitor.get_capabilities()
        if caps.npcap_available:
            self._mon_npcap_badge.set_state(f"NPCAP READY ({caps.npcap_service_state})", "live")
            npcap_idx = self._mon_mode_combo.findData("npcap_live")
            if npcap_idx >= 0 and self._active_mon_uid is None:
                self._mon_mode_combo.setCurrentIndex(npcap_idx)
        else:
            lbl = (
                "NPCAP SERVICE STOPPED"
                if caps.npcap_service_state == "STOPPED"
                else "NPCAP MISSING · REPLAY ONLY"
            )
            self._mon_npcap_badge.set_state(lbl, "info")
            rep_idx = self._mon_mode_combo.findData("pcap_replay")
            if rep_idx >= 0 and self._active_mon_uid is None:
                self._mon_mode_combo.setCurrentIndex(rep_idx)

        self._mon_npcap_badge.setToolTip(caps.driver_summary)
        cur_dev = self._mon_iface_combo.currentData()
        self._mon_iface_combo.clear()
        self._adapter_labels.clear()
        if caps.interface_details:
            for info in caps.interface_details:
                self._adapter_labels[info.device_id] = info.display_label
                self._mon_iface_combo.addItem(info.display_label, info.device_id)
        else:
            for iface in caps.interfaces:
                self._adapter_labels[iface] = iface
                self._mon_iface_combo.addItem(iface, iface)

        if cur_dev:
            idx = self._mon_iface_combo.findData(cur_dev)
            if idx >= 0:
                self._mon_iface_combo.setCurrentIndex(idx)
        self._on_monitor_iface_changed()
        self._refresh_monitor_sessions_table()

    def _refresh_monitor_sessions_table(self) -> None:
        if self._live_monitor is None:
            return
        sessions = self._live_monitor.list_sessions(limit=25)
        self._mon_sessions_table.setRowCount(len(sessions))
        for row, s in enumerate(sessions):
            friendly = self._adapter_labels.get(s.interface_name, s.interface_name)
            detail_txt = (
                s.error_message[:64]
                if s.error_message
                else (s.started_at.strftime("%H:%M:%S UTC") if s.started_at else "—")
            )
            self._mon_sessions_table.setItem(row, 0, QTableWidgetItem(s.session_uid[:12]))
            self._mon_sessions_table.setItem(row, 1, QTableWidgetItem(s.mode))
            iface_item = QTableWidgetItem(friendly)
            iface_item.setToolTip(s.interface_name)
            self._mon_sessions_table.setItem(row, 2, iface_item)
            self._mon_sessions_table.setItem(row, 3, QTableWidgetItem(s.capture_filter or "none"))
            self._mon_sessions_table.setItem(row, 4, QTableWidgetItem(s.status.upper()))
            self._mon_sessions_table.setItem(
                row, 5, QTableWidgetItem(f"{s.packets_received} / {s.packets_dropped} drop")
            )
            self._mon_sessions_table.setItem(row, 6, QTableWidgetItem(str(s.flows_emitted)))
            self._mon_sessions_table.setItem(row, 7, QTableWidgetItem(detail_txt))

    def _apply_live_stats(self, st: dict[str, Any]) -> None:
        uid = str(st.get("session_uid", ""))
        if self._active_mon_uid is not None and uid and uid != self._active_mon_uid:
            return
        status_str = str(st.get("status", "idle")).upper()
        self._apply_monitor_button_states(status_str)
        pause_tag = (
            f" ({st['pause_mode']})"
            if status_str == "PAUSED" and st.get("pause_mode") not in (None, "none")
            else ""
        )
        iface_txt = str(st.get("interface_label") or st.get("interface_name") or "")
        self._mon_live_lbl.setText(
            f"Session {uid[:8]} [{status_str}{pause_tag}] · {iface_txt} · "
            f"Mode: {st.get('mode')} · Worker: {st.get('worker_status', status_str.lower())} · "
            f"Packets: {st.get('packets_received', 0)} · Dropped: {st.get('packets_dropped', 0)} · "
            f"Flows: {st.get('flows_emitted', 0)} · "
            f"Queue: {st.get('queue_size', 0)}/{st.get('queue_maxsize', 512)}"
        )
        err = st.get("error_message")
        if err:
            self._mon_error_lbl.setText(f"Capture Error: {err}")
            self._mon_error_lbl.setVisible(True)
        elif status_str == "RUNNING":
            self._mon_error_lbl.setVisible(False)

        if status_str in {"STOPPED", "FAILED"}:
            self._monitor_timer.stop()
            self._active_mon_uid = None
            self._refresh_monitor_sessions_table()
            self.reload_all_views()
            self.telemetry_updated.emit()

    def _poll_live_monitor_stats(self) -> None:
        if self._live_monitor is None:
            self._monitor_timer.stop()
            return
        st = self._live_monitor.get_active_stats()
        if st is None:
            self._monitor_timer.stop()
            if self._active_mon_uid is not None:
                self._active_mon_uid = None
                sessions = self._live_monitor.list_sessions(limit=1)
                if sessions and sessions[0].error_message:
                    self._apply_monitor_button_states("FAILED")
                    self._mon_error_lbl.setText(f"Capture Error: {sessions[0].error_message}")
                    self._mon_error_lbl.setVisible(True)
                else:
                    self._apply_monitor_button_states("STOPPED")
            self._refresh_monitor_sessions_table()
            return
        self._apply_live_stats(st)

    def _on_start_monitor_clicked(self) -> None:
        if self._live_monitor is None:
            return
        self._mon_error_lbl.setVisible(False)
        selected_dev = str(
            self._mon_iface_combo.currentData() or self._mon_iface_combo.currentText() or ""
        )
        mode = str(self._mon_mode_combo.currentData() or "npcap_live")
        if mode == "pcap_replay" and not selected_dev:
            selected_dev = "loopback-replay"
        self._apply_monitor_button_states("STARTING")
        self._mon_live_lbl.setText(f"Opening {mode} on {self._mon_iface_combo.currentText()}...")
        try:
            rec = self._live_monitor.start_session(
                interface_name=selected_dev,
                operator_authorized=self._mon_auth_toggle.isChecked(),
                capture_filter=self._mon_filter_edit.text(),
                mode=mode,
                packet_delay_sec=0.05 if mode == "pcap_replay" else 0.0,
                on_stats=lambda st: self._live_stats_signal.emit(st),
            )
            self._active_mon_uid = rec.session_uid
            self._monitor_timer.start()
            self._poll_live_monitor_stats()
        except Exception as exc:
            self._active_mon_uid = None
            self._apply_monitor_button_states("FAILED")
            self._mon_error_lbl.setText(f"Start Monitor Failed: {exc}")
            self._mon_error_lbl.setVisible(True)
            self._refresh_monitor_sessions_table()
            QMessageBox.warning(self, "Monitor Start Failed", str(exc))

    def _on_pause_monitor_clicked(self) -> None:
        if self._live_monitor is not None:
            st = self._live_monitor.pause_session()
            if st is not None:
                self._apply_live_stats(st)
            self._refresh_monitor_sessions_table()

    def _on_resume_monitor_clicked(self) -> None:
        if self._live_monitor is not None:
            st = self._live_monitor.resume_session()
            if st is not None:
                self._apply_live_stats(st)
            self._refresh_monitor_sessions_table()

    def _on_stop_monitor_clicked(self) -> None:
        if self._live_monitor is not None:
            self._apply_monitor_button_states("STOPPING")
            st = self._live_monitor.stop_session()
            if st is not None:
                self._apply_live_stats(st)
            else:
                self._apply_monitor_button_states("STOPPED")
            self._refresh_monitor_sessions_table()
            self.telemetry_updated.emit()

    def _create_plot_widget(self, title: str, y_label: str) -> pg.PlotWidget:
        plot = pg.PlotWidget()
        style_plot_widget(plot, title=title, x_label="Capture Offset (s)", y_label=y_label)
        plot.setMinimumHeight(210)
        return plot

    def _build_visualization_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(12)

        self._charts_empty = EmptyStateWidget(
            "No Network Telemetry Data Loaded",
            (
                "Import a local .pcap or .pcapng file above to generate real traffic volume, "
                "packet count, flow rate, protocol distribution, and top-endpoint charts."
            ),
            badge_text="EMPTY · IMPORT PCAP",
            badge_variant="planned",
        )
        layout.addWidget(self._charts_empty)

        self._charts_container = QWidget()
        grid = QGridLayout(self._charts_container)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(10)

        self._volume_plot = self._create_plot_widget("Traffic Volume Over Time", "Bytes")
        self._packet_flow_plot = self._create_plot_widget("Packets & Flows Over Time", "Count")
        self._packet_flow_plot.addLegend(offset=(10, 10))
        self._protocol_plot = self._create_plot_widget("Protocol Distribution", "Flows")
        self._protocol_plot.setLabel("bottom", "Protocol", color=COLORS["text_secondary"])
        self._endpoints_plot = self._create_plot_widget(
            "Top Source vs Destination Endpoints (Bytes)", "Bytes"
        )
        self._endpoints_plot.setLabel("bottom", "Endpoint Rank", color=COLORS["text_secondary"])

        grid.addWidget(self._volume_plot, 0, 0)
        grid.addWidget(self._packet_flow_plot, 0, 1)
        grid.addWidget(self._protocol_plot, 1, 0)
        grid.addWidget(self._endpoints_plot, 1, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)

        # Endpoint summary text table below plots
        self._endpoint_summary_lbl = QLabel("")
        self._endpoint_summary_lbl.setObjectName("MonoText")
        self._endpoint_summary_lbl.setWordWrap(True)
        grid.addWidget(self._endpoint_summary_lbl, 2, 0, 1, 2)

        layout.addWidget(self._charts_container)
        return tab

    def _build_flow_explorer_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(10)

        filter_row = QHBoxLayout()
        filter_row.setSpacing(8)

        self._flow_search_input = GlassSearchBar("Search source/destination IP or protocol...")
        self._flow_search_input.textChanged.connect(self.refresh_flow_table)
        filter_row.addWidget(self._flow_search_input, 2)

        self._flow_proto_combo = QComboBox()
        self._flow_proto_combo.addItems(["ALL", "TCP", "UDP", "ICMP"])
        self._flow_proto_combo.currentTextChanged.connect(self.refresh_flow_table)
        filter_row.addWidget(self._flow_proto_combo)

        self._ml_model_combo = QComboBox()
        self._ml_model_combo.setMinimumWidth(190)
        filter_row.addWidget(self._ml_model_combo)

        self._eval_flows_btn = GlassButton(
            "Evaluate Flows (ML)", variant="primary", icon_name="models"
        )
        self._eval_flows_btn.clicked.connect(self._on_evaluate_flows_clicked)
        filter_row.addWidget(self._eval_flows_btn)

        layout.addLayout(filter_row)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self._flow_table = GlassTable(
            0,
            10,
            headers=[
                "ID",
                "Source Endpoint",
                "Destination Endpoint",
                "Protocol",
                "Duration (s)",
                "Packets",
                "Bytes",
                "First Seen (UTC)",
                "Predicted Class",
                "Score / Confidence",
            ],
        )
        self._flow_table.setSortingEnabled(True)
        self._flow_table.setMinimumHeight(240)
        self._flow_table.itemSelectionChanged.connect(self._on_flow_selected)
        f_hdr = self._flow_table.horizontalHeader()
        f_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        f_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        f_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for col in (3, 4, 5, 6, 7, 8, 9):
            f_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        splitter.addWidget(self._flow_table)

        detail_panel = GlassPanel(
            "Flow Metadata & Standardized Feature Inspector",
            badge_text="HEADER ONLY · NO PAYLOAD",
            badge_variant="live",
        )
        self._flow_detail_viewer = QPlainTextEdit()
        self._flow_detail_viewer.setObjectName("DetailViewer")
        self._flow_detail_viewer.setReadOnly(True)
        self._flow_detail_viewer.setMinimumHeight(140)
        self._flow_detail_viewer.setPlainText(
            "Select a flow row above to inspect directional statistics, TCP flags, "
            "packet/IAT distributions, and mapped StandardFlowFeatures."
        )
        detail_panel.body_layout.addWidget(self._flow_detail_viewer)
        splitter.addWidget(detail_panel)

        layout.addWidget(splitter, 1)
        return tab

    def _build_dataset_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(10, 12, 10, 10)
        layout.setSpacing(12)

        # Catalog panel (CICIDS2017 & UNSW-NB15)
        catalog_panel = GlassPanel(
            "Supported Public Cybersecurity Datasets (Manual Download Guidance)",
            badge_text="CICIDS2017 · UNSW-NB15",
            badge_variant="info",
        )
        self._catalog_table = GlassTable(
            0,
            5,
            headers=["Key", "Dataset Name", "Version / Release", "Status", "Official Source URL"],
        )
        self._catalog_table.setMinimumHeight(105)
        self._catalog_table.itemSelectionChanged.connect(self._on_catalog_selected)
        c_hdr = self._catalog_table.horizontalHeader()
        c_hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        c_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        c_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        c_hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        c_hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        catalog_panel.body_layout.addWidget(self._catalog_table)

        self._catalog_instructions = QPlainTextEdit()
        self._catalog_instructions.setObjectName("DetailViewer")
        self._catalog_instructions.setReadOnly(True)
        self._catalog_instructions.setMaximumHeight(95)
        catalog_panel.body_layout.addWidget(self._catalog_instructions)
        layout.addWidget(catalog_panel)

        # Dataset Imports + Explorer
        imports_panel = GlassPanel(
            "Imported Datasets, Class Imbalance & Normalization Explorer",
            badge_text="RAW / PROCESSED SEPARATED",
            badge_variant="live",
        )
        self._dataset_imports_table = GlassTable(
            0,
            7,
            headers=["ID", "Dataset", "File", "Rows", "Cols", "Missing", "Imbalance Ratio"],
        )
        self._dataset_imports_table.setMinimumHeight(130)
        self._dataset_imports_table.itemSelectionChanged.connect(self._on_dataset_import_selected)
        d_hdr = self._dataset_imports_table.horizontalHeader()
        for col in (0, 1, 3, 4, 5, 6):
            d_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        d_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        imports_panel.body_layout.addWidget(self._dataset_imports_table)

        self._dataset_detail_viewer = QPlainTextEdit()
        self._dataset_detail_viewer.setObjectName("DetailViewer")
        self._dataset_detail_viewer.setReadOnly(True)
        self._dataset_detail_viewer.setMinimumHeight(160)
        self._dataset_detail_viewer.setPlainText(
            "Import a CSV dataset (CICIDS2017, UNSW-NB15, or custom) to inspect missing values, "
            "duplicate rows, class imbalance, numerical statistics, and normalization audit logs."
        )
        imports_panel.body_layout.addWidget(self._dataset_detail_viewer)
        layout.addWidget(imports_panel)

        # Capture & Processing Job History
        history_panel = GlassPanel(
            "Capture & Background Job History",
            badge_text="AUDIT LOG",
            badge_variant="info",
        )
        self._jobs_table = GlassTable(
            0,
            6,
            headers=["Job ID", "Type", "Target", "Status", "Progress", "Error / Notes"],
        )
        self._jobs_table.setMinimumHeight(125)
        j_hdr = self._jobs_table.horizontalHeader()
        for col in (0, 1, 3, 4):
            j_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        j_hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        j_hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        history_panel.body_layout.addWidget(self._jobs_table)
        layout.addWidget(history_panel)

        return tab

    # ------------------------------------------------------------------
    # Import Actions & Worker Wiring
    # ------------------------------------------------------------------

    def _on_import_pcap_clicked(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select Local PCAP or PCAPNG File",
            "",
            "Packet Captures (*.pcap *.pcapng);;All Files (*)",
        )
        if selected:
            self.start_pcap_import(selected)

    def _on_import_csv_clicked(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Select Cybersecurity CSV Dataset",
            "",
            "CSV Datasets (*.csv);;All Files (*)",
        )
        if selected:
            mode_map = {
                "Auto-Detect": "auto",
                "CICIDS2017": "cicids2017",
                "UNSW-NB15": "unsw_nb15",
                "Custom CSV": "custom_csv",
            }
            hint = mode_map.get(self._dataset_mode_combo.currentText(), "auto")
            self.start_csv_import(selected, dataset_key_hint=hint)

    def start_pcap_import(self, file_path: str | Path) -> None:
        """Launch non-blocking PCAP ingestion on a QThread worker."""
        self._begin_job_ui(f"Starting PCAP import: {Path(file_path).name}")
        worker = PcapImportWorker(self._telemetry, file_path)
        self._wire_and_start_worker(worker)

    def start_csv_import(
        self,
        file_path: str | Path,
        *,
        dataset_key_hint: str = "auto",
    ) -> None:
        """Launch non-blocking CSV dataset inspection & normalization on a QThread worker."""
        self._begin_job_ui(f"Starting CSV dataset import: {Path(file_path).name}")
        worker = DatasetImportWorker(
            self._datasets,
            file_path,
            dataset_key_hint=dataset_key_hint,
        )
        self._wire_and_start_worker(worker)

    def _on_evaluate_flows_clicked(self) -> None:
        if self._ml is None:
            return
        idx = self._ml_model_combo.currentIndex()
        if idx < 0 or idx >= len(self._ml_model_ids):
            self._error_banner.setText(
                "No validated trained model selected. "
                "Train or validate a model in Model Laboratory."
            )
            self._error_banner.setVisible(True)
            return
        model_id = self._ml_model_ids[idx]
        selected_rows = self._flow_table.selectionModel().selectedRows()
        flow_ids: list[int] | None = None
        if selected_rows:
            flow_ids = [
                int(self._flow_table.item(r.row(), 0).text())
                for r in selected_rows
                if self._flow_table.item(r.row(), 0) is not None
            ]
        self.start_flow_evaluation(model_id, flow_ids=flow_ids)

    def start_flow_evaluation(self, model_id: int, *, flow_ids: list[int] | None = None) -> None:
        """Run compatible ML inference on captured flows via background QThread worker."""
        if self._ml is None:
            return
        self._begin_job_ui("Running ML flow evaluation...")
        worker = MLInferenceWorker(self._ml, model_id, flow_ids=flow_ids)
        self._wire_and_start_worker(worker)

    def _wire_and_start_worker(self, worker) -> None:
        self._active_worker = worker
        worker.progress_changed.connect(self._on_worker_progress)
        worker.completed.connect(self._on_worker_completed)
        worker.cancelled.connect(self._on_worker_cancelled)
        worker.failed.connect(self._on_worker_failed)
        self._workers.start_worker(worker)

    def _begin_job_ui(self, status_text: str) -> None:
        self._error_banner.setVisible(False)
        self._progress_bar.setValue(5)
        self._job_status_label.setText(status_text)
        self._import_pcap_btn.setEnabled(False)
        self._import_csv_btn.setEnabled(False)
        self._cancel_btn.setEnabled(True)

    def _end_job_ui(self) -> None:
        self._active_worker = None
        self._import_pcap_btn.setEnabled(True)
        self._import_csv_btn.setEnabled(True)
        self._cancel_btn.setEnabled(False)

    def _on_cancel_clicked(self) -> None:
        if self._active_worker is not None:
            self._active_worker.request_cancel()
            self._job_status_label.setText("Cancellation requested — stopping safely...")
            self._cancel_btn.setEnabled(False)

    def _on_worker_progress(self, pct: int, message: str) -> None:
        self._progress_bar.setValue(pct)
        self._job_status_label.setText(message)

    def _on_worker_completed(self, summary: dict) -> None:
        self._progress_bar.setValue(100)
        if "flows_extracted" in summary:
            self._job_status_label.setText(
                f"Imported {summary['file_name']}: {summary['packets_total']:,} packets, "
                f"{summary['flows_extracted']:,} flows extracted."
            )
        elif "evaluated_count" in summary:
            self._job_status_label.setText(
                f"Evaluated {summary['evaluated_count']} flows with "
                f"{summary['model_name']} {summary['model_version']}."
            )
        else:
            self._job_status_label.setText(
                f"Imported {summary['file_name']} ({summary['dataset_key']}): "
                f"{summary['total_rows']:,} rows, {summary['total_columns']} columns."
            )
        self._end_job_ui()
        self.reload_all_views()
        self.telemetry_updated.emit()

    def _on_worker_cancelled(self, reason: str) -> None:
        self._progress_bar.setValue(0)
        self._job_status_label.setText(f"Cancelled: {reason}")
        self._end_job_ui()
        self.reload_all_views()
        self.telemetry_updated.emit()

    def _on_worker_failed(self, error_msg: str) -> None:
        self._progress_bar.setValue(0)
        self._job_status_label.setText("Import failed — see error details below.")
        self._error_banner.setText(f"Processing Error: {error_msg}")
        self._error_banner.setVisible(True)
        self._end_job_ui()
        self.reload_all_views()
        self.telemetry_updated.emit()

    # ------------------------------------------------------------------
    # Data Refresh & PyQtGraph Rendering
    # ------------------------------------------------------------------

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Refresh Network Monitor telemetry when page is activated or updated."""
        _ = snapshot
        self.reload_all_views()

    def reload_all_views(self) -> None:
        """Reload overview cards, PyQtGraph plots, flow table, ML selector, and datasets."""
        self._refresh_overview()
        self._refresh_charts()
        self._refresh_ml_model_selector()
        self.refresh_flow_table()
        self._refresh_datasets_and_jobs()
        if self._live_monitor is not None and self._live_monitor.get_active_stats() is None:
            self._refresh_monitor_sessions_table()

    def _refresh_ml_model_selector(self) -> None:
        self._ml_model_combo.clear()
        self._ml_model_ids = []
        if self._ml is None:
            self._ml_model_combo.addItem("ML service unavailable")
            self._eval_flows_btn.setEnabled(False)
            return
        models = [m for m in self._ml.list_models(limit=50) if m.validation_status == "validated"]
        if not models:
            self._ml_model_combo.addItem("No validated model available")
            self._eval_flows_btn.setEnabled(False)
            return
        for m in models:
            self._ml_model_ids.append(m.id)
            tag = " [ACTIVE]" if m.is_active else ""
            self._ml_model_combo.addItem(f"{m.model_name} {m.model_version} ({m.algorithm}){tag}")
        self._eval_flows_btn.setEnabled(True)

    def _refresh_overview(self) -> None:
        overview = self._telemetry.get_overview()
        has_data = overview["capture_count"] > 0
        state = "active" if has_data else "planned"
        prov_detail = (
            f"Imported ({overview['capture_count']} file(s))" if has_data else "No capture imported"
        )

        self._metric_cards["packets"].update_data(
            f"{overview['total_packets']:,}",
            prov_detail,
            state=state,
            is_demo=False,
        )
        self._metric_cards["flows"].update_data(
            f"{overview['total_flows']:,}",
            "Bidirectional flows",
            state=state,
            is_demo=False,
        )
        self._metric_cards["bytes"].update_data(
            _format_bytes(overview["total_bytes"]),
            "Wire byte volume",
            state=state,
            is_demo=False,
        )
        self._metric_cards["tcp"].update_data(
            f"{overview['tcp_flows']:,}",
            "TCP bidirectional flows",
            state=state,
            is_demo=False,
        )
        self._metric_cards["udp"].update_data(
            f"{overview['udp_flows']:,}",
            "UDP bidirectional flows",
            state=state,
            is_demo=False,
        )
        active_jobs = int(overview["active_jobs"])
        self._metric_cards["jobs"].update_data(
            f"{active_jobs}",
            "Running worker threads" if active_jobs else "Worker queue idle",
            state="standby" if active_jobs else "planned",
            is_demo=False,
        )

    def _refresh_charts(self) -> None:
        buckets = self._telemetry.get_telemetry_buckets()
        overview = self._telemetry.get_overview()
        if not buckets and overview["total_flows"] == 0:
            self._charts_empty.setVisible(True)
            self._charts_container.setVisible(False)
            return

        self._charts_empty.setVisible(False)
        self._charts_container.setVisible(True)

        # 1 & 2: Time-series plots
        self._volume_plot.clear()
        self._packet_flow_plot.clear()
        if buckets:
            t0 = buckets[0].bucket_epoch
            xs = [round(b.bucket_epoch - t0, 3) for b in buckets]
            bytes_y = [b.byte_count for b in buckets]
            pkts_y = [b.packet_count for b in buckets]
            flows_y = [b.flow_count for b in buckets]

            self._volume_plot.plot(
                xs,
                bytes_y,
                pen=pg.mkPen(COLORS["accent_blue"], width=2),
                symbol="o",
                symbolSize=5,
                symbolBrush=COLORS["accent_blue"],
            )
            self._packet_flow_plot.plot(
                xs,
                pkts_y,
                name="Packets",
                pen=pg.mkPen(COLORS["accent_emerald"], width=2),
                symbol="o",
                symbolSize=5,
                symbolBrush=COLORS["accent_emerald"],
            )
            self._packet_flow_plot.plot(
                xs,
                flows_y,
                name="New Flows",
                pen=pg.mkPen(COLORS["accent_amber"], width=2),
                symbol="t",
                symbolSize=5,
                symbolBrush=COLORS["accent_amber"],
            )

        # 3: Protocol distribution bar chart
        self._protocol_plot.clear()
        proto_counts = [overview["tcp_flows"], overview["udp_flows"], overview["other_flows"]]
        proto_x = [0, 1, 2]
        bars = pg.BarGraphItem(
            x=proto_x,
            height=proto_counts,
            width=0.55,
            brushes=[COLORS["accent_blue"], COLORS["accent_emerald"], COLORS["accent_amber"]],
        )
        self._protocol_plot.addItem(bars)
        self._protocol_plot.getAxis("bottom").setTicks([[(0, "TCP"), (1, "UDP"), (2, "Other")]])

        # 4: Top endpoints
        self._endpoints_plot.clear()
        endpoints = self._telemetry.get_top_endpoints(limit=5)
        src_list = endpoints["sources"]
        dst_list = endpoints["destinations"]
        if src_list or dst_list:
            max_len = max(len(src_list), len(dst_list))
            ranks = list(range(max_len))
            src_vals = [src_list[i][1] if i < len(src_list) else 0 for i in ranks]
            dst_vals = [dst_list[i][1] if i < len(dst_list) else 0 for i in ranks]
            self._endpoints_plot.addItem(
                pg.BarGraphItem(
                    x=[r - 0.18 for r in ranks],
                    height=src_vals,
                    width=0.34,
                    brush=COLORS["accent_blue"],
                )
            )
            self._endpoints_plot.addItem(
                pg.BarGraphItem(
                    x=[r + 0.18 for r in ranks],
                    height=dst_vals,
                    width=0.34,
                    brush=COLORS["accent_emerald"],
                )
            )
            src_txt = ", ".join(f"{ip} ({_format_bytes(b)})" for ip, b in src_list[:4]) or "None"
            dst_txt = ", ".join(f"{ip} ({_format_bytes(b)})" for ip, b in dst_list[:4]) or "None"
            self._endpoint_summary_lbl.setText(
                f"Top Sources [Blue]: {src_txt}   |   Top Destinations [Emerald]: {dst_txt}"
            )

    def refresh_flow_table(self) -> None:
        """Query and populate the searchable/sortable Flow Explorer table."""
        search = self._flow_search_input.text()
        proto = self._flow_proto_combo.currentText()
        flows = self._telemetry.query_flows(search_text=search, protocol=proto, limit=500)
        preds_by_flow = (
            self._ml.get_latest_predictions_by_flow([f.id for f in flows])
            if self._ml is not None and flows
            else {}
        )

        self._flow_table.setSortingEnabled(False)
        self._flow_table.setRowCount(len(flows))
        for row, flow in enumerate(flows):
            src_ep = f"{flow.src_ip}:{flow.src_port}" if flow.src_port is not None else flow.src_ip
            dst_ep = f"{flow.dst_ip}:{flow.dst_port}" if flow.dst_port is not None else flow.dst_ip
            ts_str = datetime.fromtimestamp(flow.first_seen, tz=UTC).strftime("%Y-%m-%d %H:%M:%S")

            id_item = QTableWidgetItem()
            id_item.setData(Qt.ItemDataRole.DisplayRole, flow.id)
            dur_item = QTableWidgetItem()
            dur_item.setData(Qt.ItemDataRole.DisplayRole, round(flow.duration_sec, 4))
            pkts_item = QTableWidgetItem()
            pkts_item.setData(Qt.ItemDataRole.DisplayRole, flow.total_packets)
            bytes_item = QTableWidgetItem()
            bytes_item.setData(Qt.ItemDataRole.DisplayRole, flow.total_bytes)

            pred = preds_by_flow.get(flow.id)
            if pred is None:
                pred_cls = "—"
                score_txt = "—"
            elif pred.model_type == "anomaly_detection":
                pred_cls = f"{pred.predicted_class} ({pred.model_version})"
                score_txt = f"anom_score={pred.anomaly_score}"
            else:
                pred_cls = f"{pred.predicted_class} ({pred.model_version})"
                conf = pred.confidence_or_probability
                score_txt = f"prob={conf:.2%}" if conf is not None else "N/A"

            self._flow_table.setItem(row, 0, id_item)
            self._flow_table.setItem(row, 1, QTableWidgetItem(src_ep))
            self._flow_table.setItem(row, 2, QTableWidgetItem(dst_ep))
            self._flow_table.setItem(row, 3, QTableWidgetItem(flow.protocol))
            self._flow_table.setItem(row, 4, dur_item)
            self._flow_table.setItem(row, 5, pkts_item)
            self._flow_table.setItem(row, 6, bytes_item)
            self._flow_table.setItem(row, 7, QTableWidgetItem(ts_str))
            self._flow_table.setItem(row, 8, QTableWidgetItem(pred_cls))
            self._flow_table.setItem(row, 9, QTableWidgetItem(score_txt))

        self._flow_table.setSortingEnabled(True)

    def _on_flow_selected(self) -> None:
        selected_rows = self._flow_table.selectionModel().selectedRows()
        if not selected_rows:
            return
        row_idx = selected_rows[0].row()
        id_item = self._flow_table.item(row_idx, 0)
        if id_item is None:
            return
        flow_id = int(id_item.text())
        flow, feature = self._telemetry.get_flow_detail(flow_id)
        if flow is None:
            return

        lines = [
            f"Flow UID: {flow.flow_uid}  |  Provenance: {flow.source_provenance}",
            f"Endpoints: {flow.src_ip}:{flow.src_port}  <->  {flow.dst_ip}:{flow.dst_port}  "
            f"[{flow.protocol}]",
            f"Timing: duration={flow.duration_sec:.6f}s  "
            f"(first={flow.first_seen:.6f}, last={flow.last_seen:.6f})",
            f"Forward: {flow.fwd_packets} pkts / {flow.fwd_bytes} bytes   |   "
            f"Reverse: {flow.bwd_packets} pkts / {flow.bwd_bytes} bytes",
            f"TCP Flags: {flow.tcp_flags or 'N/A (Non-TCP or none observed)'}",
            f"Packet Size Stats: min={flow.pkt_size_min}, max={flow.pkt_size_max}, "
            f"mean={flow.pkt_size_mean}, std={flow.pkt_size_std}",
            f"Inter-Arrival Time (s): min={flow.iat_min}, max={flow.iat_max}, "
            f"mean={flow.iat_mean}, std={flow.iat_std}",
        ]
        if feature is not None:
            lines.append(
                f"Standardized Schema ({feature.schema_version}): "
                f"{feature.normalized_features_json}"
            )
        if self._ml is not None:
            pred = self._ml.get_latest_predictions_by_flow([flow.id]).get(flow.id)
            if pred is not None:
                lines.append(
                    f"Latest ML Prediction: class={pred.predicted_class} | "
                    f"model={pred.model_name} {pred.model_version} ({pred.model_type}) | "
                    f"anomaly_score={pred.anomaly_score} | "
                    f"probability={pred.confidence_or_probability} | "
                    f"threshold={pred.decision_threshold} | "
                    f"timestamp={pred.predicted_at.strftime('%Y-%m-%d %H:%M:%S UTC')}"
                )
        self._flow_detail_viewer.setPlainText("\n".join(lines))

    def _refresh_datasets_and_jobs(self) -> None:
        # Catalog
        catalog = self._datasets.list_catalog()
        self._catalog_table.setRowCount(len(catalog))
        for row, meta in enumerate(catalog):
            self._catalog_table.setItem(row, 0, QTableWidgetItem(meta.dataset_key))
            self._catalog_table.setItem(row, 1, QTableWidgetItem(meta.dataset_name))
            self._catalog_table.setItem(row, 2, QTableWidgetItem(meta.version_or_release))
            self._catalog_table.setItem(row, 3, QTableWidgetItem(meta.download_status))
            self._catalog_table.setItem(row, 4, QTableWidgetItem(meta.source_url))
        if catalog and not self._catalog_instructions.toPlainText().strip():
            self._catalog_instructions.setPlainText(
                f"[{catalog[0].dataset_name}]\nLicense: {catalog[0].license_terms}\n"
                f"{catalog[0].official_instructions}"
            )

        # Dataset Imports
        imports = self._datasets.list_imports()
        self._dataset_imports_table.setRowCount(len(imports))
        for row, imp in enumerate(imports):
            ratio_txt = f"{imp.imbalance_ratio}:1" if imp.imbalance_ratio is not None else "N/A"
            self._dataset_imports_table.setItem(row, 0, QTableWidgetItem(str(imp.id)))
            self._dataset_imports_table.setItem(row, 1, QTableWidgetItem(imp.dataset_key))
            self._dataset_imports_table.setItem(row, 2, QTableWidgetItem(imp.file_name))
            self._dataset_imports_table.setItem(row, 3, QTableWidgetItem(f"{imp.total_rows:,}"))
            self._dataset_imports_table.setItem(row, 4, QTableWidgetItem(str(imp.total_columns)))
            self._dataset_imports_table.setItem(
                row, 5, QTableWidgetItem(f"{imp.missing_values_count:,}")
            )
            self._dataset_imports_table.setItem(row, 6, QTableWidgetItem(ratio_txt))

        # Processing Jobs
        jobs = self._telemetry.list_jobs()
        self._jobs_table.setRowCount(len(jobs))
        for row, job in enumerate(jobs):
            self._jobs_table.setItem(row, 0, QTableWidgetItem(str(job.id)))
            self._jobs_table.setItem(row, 1, QTableWidgetItem(job.job_type))
            self._jobs_table.setItem(row, 2, QTableWidgetItem(job.target_name))
            self._jobs_table.setItem(row, 3, QTableWidgetItem(job.status.upper()))
            self._jobs_table.setItem(row, 4, QTableWidgetItem(f"{job.progress_pct}%"))
            self._jobs_table.setItem(row, 5, QTableWidgetItem(job.error_message or "OK"))

    def _on_catalog_selected(self) -> None:
        rows = self._catalog_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        catalog = self._datasets.list_catalog()
        if 0 <= idx < len(catalog):
            meta = catalog[idx]
            self._catalog_instructions.setPlainText(
                f"[{meta.dataset_name}]\nLicense: {meta.license_terms}\n"
                f"{meta.official_instructions}"
            )

    def _on_dataset_import_selected(self) -> None:
        rows = self._dataset_imports_table.selectionModel().selectedRows()
        if not rows:
            return
        idx = rows[0].row()
        imports = self._datasets.list_imports()
        if not (0 <= idx < len(imports)):
            return
        imp = imports[idx]
        summary = json.loads(imp.inspection_summary_json or "{}")
        norm_log = json.loads(imp.normalization_log_json or "[]")
        steps_text = "\n".join(
            f"  - {entry.get('step')}: {entry.get('detail')}" for entry in norm_log
        )
        lines = [
            f"Dataset: {imp.dataset_key}  |  File: {imp.file_name}  |  "
            f"Status: {imp.processing_status}",
            f"Raw Path: {imp.raw_file_path}",
            f"Processed Path: {imp.processed_file_path}",
            f"Rows: {imp.total_rows}  |  Columns: {imp.total_columns}  |  "
            f"Missing: {imp.missing_values_count}  |  Duplicates: {imp.duplicate_rows_count}",
            f"Label Column: {imp.label_column}  |  "
            f"Normal: {summary.get('normal_count', 0)}  |  "
            f"Malicious: {summary.get('malicious_count', 0)}  |  "
            f"Imbalance Ratio: {imp.imbalance_ratio}",
            f"Class Distribution: {json.dumps(summary.get('class_distribution', {}))}",
            f"Highly Imbalanced (<5%): {summary.get('highly_imbalanced_classes', [])}",
            f"Top Numeric Correlations: {json.dumps(summary.get('top_correlations', [])[:4])}",
            "Normalization Pipeline Steps (no oversampling/undersampling applied):",
            steps_text,
        ]
        self._dataset_detail_viewer.setPlainText("\n".join(lines))
