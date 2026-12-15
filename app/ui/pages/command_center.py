"""Command Center Apple-inspired dashboard backed by live AEGIS database telemetry."""

from __future__ import annotations

from PySide6.QtCore import QSize, Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from app.services.system_status import SystemStatusSnapshot
from app.ui.components.empty_state import EmptyStateWidget
from app.ui.components.metric_card import MetricCard
from app.ui.components.section_panel import SectionPanel
from app.ui.components.status_badge import StatusBadge
from app.ui.pages.base_page import BasePage
from app.ui.resources.icons import render_svg_icon
from app.ui.themes.dark_theme import COLORS, FONT_MONO


def _format_bytes(num_bytes: int) -> str:
    value = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{num_bytes} B"


class _KeyValueList(QWidget):
    """Compact key-value telemetry list styled with Apple tabular alignment."""

    def __init__(self, rows: tuple[tuple[str, str], ...], parent=None) -> None:
        super().__init__(parent)
        self._labels: dict[str, QLabel] = {}
        self.setMinimumWidth(0)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        for idx, (key, title) in enumerate(rows):
            row_frame = QFrame()
            row_frame.setMinimumWidth(0)
            row_layout = QHBoxLayout(row_frame)
            row_layout.setContentsMargins(0, 2, 0, 2)
            row_layout.setSpacing(8)

            key_lbl = QLabel(title)
            key_lbl.setObjectName("MutedText")
            key_lbl.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            row_layout.addWidget(key_lbl, 1)

            val_lbl = QLabel("—")
            val_lbl.setStyleSheet(
                f"font-family: {FONT_MONO}; font-size: 12px; "
                f"font-weight: 600; color: {COLORS['text_primary']};"
            )
            val_lbl.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Preferred)
            val_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            row_layout.addWidget(val_lbl)
            self._labels[key] = val_lbl
            layout.addWidget(row_frame)

            if idx < len(rows) - 1:
                div = QFrame()
                div.setObjectName("Divider")
                layout.addWidget(div)

    def set_value(self, key: str, value: str, *, color: str | None = None) -> None:
        lbl = self._labels.get(key)
        if lbl is None:
            return
        lbl.setText(value)
        fg = color or COLORS["text_primary"]
        lbl.setStyleSheet(
            f"font-family: {FONT_MONO}; font-size: 12px; font-weight: 600; color: {fg};"
        )


class CommandCenterPage(BasePage):
    """Primary Apple-inspired workstation dashboard surfacing live security posture."""

    refresh_requested = Signal()
    open_module_requested = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._metric_cards: dict[str, MetricCard] = {}

        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        outer_layout.addWidget(scroll)

        container = QWidget()
        container.setMinimumWidth(0)
        self._main_layout = QVBoxLayout(container)
        self._main_layout.setContentsMargins(18, 16, 18, 18)
        self._main_layout.setSpacing(12)
        scroll.setWidget(container)

        self._build_status_strip()
        self._build_metric_row()
        self._build_summary_bento_row()
        self._build_cases_row()
        self._build_operations_row()
        self._build_activity_panel()
        self._main_layout.addStretch(1)

    def _build_status_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(10)

        self._posture_badge = StatusBadge("LOCAL TELEMETRY · ACTIVE", "live")
        layout.addWidget(self._posture_badge)

        self._runtime_summary = QLabel("Initializing workstation telemetry...")
        self._runtime_summary.setObjectName("MonoText")
        self._runtime_summary.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        layout.addWidget(self._runtime_summary, 1)

        refresh_btn = QPushButton(" Refresh")
        refresh_btn.setObjectName("ActionButton")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setIcon(render_svg_icon("refresh", COLORS["text_primary"], size=14))
        refresh_btn.setIconSize(QSize(14, 14))
        refresh_btn.clicked.connect(self.refresh_requested.emit)
        layout.addWidget(refresh_btn)

        self._main_layout.addWidget(strip)

    def _build_metric_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        defaults = (
            ("system_health", "System Health", "CHECKING...", "Initializing runtime checks", False),
            ("network_monitor", "Network Activity", "0 FLOWS", "No captures imported", False),
            ("threat_detection", "Threat Monitoring", "CLEAR", "0 suspicious predictions", False),
            ("ai_agents", "AI Agents & Graph", "6 AGENTS", "LangGraph ready", False),
            ("model_status", "ML Model Runtime", "0 MODELS", "Registry ready", False),
        )
        for col, (key, label, value, detail, is_demo) in enumerate(defaults):
            card = MetricCard(
                label, value, detail, state="planned", is_demo=is_demo, clickable=True
            )
            card.clicked.connect(lambda target=key: self._on_metric_clicked(target))
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)

        self._main_layout.addLayout(grid)

    def _build_summary_bento_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        # 1. Network Activity Summary
        net_panel = SectionPanel(
            "Network Activity",
            badge_text="TELEMETRY",
            badge_variant="info",
        )
        self._net_kv = _KeyValueList(
            (
                ("captures", "Imported Captures"),
                ("flows", "Bidirectional Flows"),
                ("packets", "Packets Ingested"),
                ("bytes", "Wire Volume"),
                ("protocols", "TCP / UDP / Other"),
                ("datasets", "CSV Datasets"),
            )
        )
        net_panel.body_layout.addWidget(self._net_kv)
        net_panel.body_layout.addStretch(1)
        net_btn = QPushButton("Monitor")
        net_btn.setObjectName("SecondaryButton")
        net_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        net_btn.clicked.connect(lambda: self.open_module_requested.emit("network_monitor"))
        net_panel.add_header_widget(net_btn)
        grid.addWidget(net_panel, 0, 0)

        # 2. Threat Monitoring & ML Model Status
        ml_panel = SectionPanel(
            "Threat & ML Status",
            badge_text="ML",
            badge_variant="active",
        )
        self._ml_kv = _KeyValueList(
            (
                ("validated", "Validated Models"),
                ("active_model", "Featured Model"),
                ("best_f1", "Best Held-Out F1"),
                ("scored_flows", "Flows Scored"),
                ("suspicious_flows", "Flagged Predictions"),
                ("open_incidents", "Open / Confirmed"),
            )
        )
        ml_panel.body_layout.addWidget(self._ml_kv)
        ml_panel.body_layout.addStretch(1)
        ml_btn = QPushButton("Model Lab")
        ml_btn.setObjectName("SecondaryButton")
        ml_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        ml_btn.clicked.connect(lambda: self.open_module_requested.emit("model_laboratory"))
        ml_panel.add_header_widget(ml_btn)
        grid.addWidget(ml_panel, 0, 1)

        # 3. AI Agents & LangGraph Posture
        agent_panel = SectionPanel(
            "AI Agents & Graph",
            badge_text="6 AGENTS",
            badge_variant="live",
        )
        self._agent_kv = _KeyValueList(
            (
                ("roster", "Agent Roster"),
                ("solo_runs", "Solo Runs"),
                ("investigations", "Investigations"),
                ("latest_run", "Latest Run"),
                ("llm_mode", "LLM Fallback"),
                ("guardrail", "Response Policy"),
            )
        )
        agent_panel.body_layout.addWidget(self._agent_kv)
        agent_panel.body_layout.addStretch(1)
        agent_btn = QPushButton("AI Agents")
        agent_btn.setObjectName("SecondaryButton")
        agent_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        agent_btn.clicked.connect(lambda: self.open_module_requested.emit("ai_agents"))
        agent_panel.add_header_widget(agent_btn)
        grid.addWidget(agent_panel, 0, 2)

        for col in range(3):
            grid.setColumnStretch(col, 1)
        self._main_layout.addLayout(grid)

    def _build_cases_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        # Recent Investigations
        inv_panel = SectionPanel(
            "Recent Investigations",
            badge_text="LANGGRAPH",
            badge_variant="info",
        )
        inv_open = QPushButton("Open Investigation Lab")
        inv_open.setObjectName("SecondaryButton")
        inv_open.setCursor(Qt.CursorShape.PointingHandCursor)
        inv_open.clicked.connect(lambda: self.open_module_requested.emit("investigation_lab"))
        inv_panel.add_header_widget(inv_open)

        self._inv_stack = QStackedWidget()
        self._inv_empty = EmptyStateWidget(
            "No Investigations Recorded",
            (
                "Launch a coordinated LangGraph investigation in Investigation Lab to track "
                "agent timelines, correlated evidence, and advisory defensive actions."
            ),
            badge_text="IDLE",
            badge_variant="planned",
        )
        self._inv_table = QTableWidget(0, 5)
        self._inv_table.setHorizontalHeaderLabels(["UID", "Title", "Status", "Steps", "Created"])
        self._inv_table.verticalHeader().setVisible(False)
        self._inv_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._inv_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._inv_table.setMinimumHeight(185)
        self._inv_table.itemDoubleClicked.connect(
            lambda _item: self.open_module_requested.emit("investigation_lab")
        )
        inv_hdr = self._inv_table.horizontalHeader()
        for col in (0, 2, 3, 4):
            inv_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        inv_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._inv_stack.addWidget(self._inv_empty)
        self._inv_stack.addWidget(self._inv_table)
        inv_panel.body_layout.addWidget(self._inv_stack)
        grid.addWidget(inv_panel, 0, 0)

        # Recent Incidents
        inc_panel = SectionPanel(
            "Recent Incidents",
            badge_text="CASE LIFECYCLE",
            badge_variant="standby",
        )
        inc_open = QPushButton("Open Incident Reports")
        inc_open.setObjectName("SecondaryButton")
        inc_open.setCursor(Qt.CursorShape.PointingHandCursor)
        inc_open.clicked.connect(lambda: self.open_module_requested.emit("incident_reports"))
        inc_panel.add_header_widget(inc_open)

        self._inc_stack = QStackedWidget()
        self._inc_empty = EmptyStateWidget(
            "No Security Incidents Recorded",
            (
                "AEGIS never fabricates synthetic incidents. Convert completed investigations or "
                "document manual cases in Incident Reports."
            ),
            badge_text="CLEAR",
            badge_variant="planned",
        )
        self._inc_table = QTableWidget(0, 5)
        self._inc_table.setHorizontalHeaderLabels(
            ["UID", "Title", "Severity", "State", "Status"]
        )
        self._inc_table.verticalHeader().setVisible(False)
        self._inc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._inc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._inc_table.setMinimumHeight(185)
        self._inc_table.itemDoubleClicked.connect(
            lambda _item: self.open_module_requested.emit("incident_reports")
        )
        inc_hdr = self._inc_table.horizontalHeader()
        for col in (0, 2, 3, 4):
            inc_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        inc_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._inc_stack.addWidget(self._inc_empty)
        self._inc_stack.addWidget(self._inc_table)
        inc_panel.body_layout.addWidget(self._inc_stack)
        grid.addWidget(inc_panel, 0, 1)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self._main_layout.addLayout(grid)

    def _build_operations_row(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        # Left: Recent ML Detections + Local Threat Intel count
        det_panel = SectionPanel(
            "Recent Detections & Threat Intel",
            badge_text="ML + IOC",
            badge_variant="live",
        )
        self._ti_posture_lbl = QLabel("Local Offline IOCs: 0")
        self._ti_posture_lbl.setObjectName("MonoText")
        ti_btn = QPushButton("Threat Intel")
        ti_btn.setObjectName("SecondaryButton")
        ti_btn.clicked.connect(lambda: self.open_module_requested.emit("threat_intelligence"))
        det_btn = QPushButton("Threat Detection")
        det_btn.setObjectName("SecondaryButton")
        det_btn.clicked.connect(lambda: self.open_module_requested.emit("threat_detection"))
        det_panel.add_header_widget(ti_btn)
        det_panel.add_header_widget(det_btn)
        det_panel.body_layout.addWidget(self._ti_posture_lbl)

        self._det_table = QTableWidget(0, 5)
        self._det_table.setHorizontalHeaderLabels(
            ["Flow ID", "Endpoints", "Protocol", "Class", "Model"]
        )
        self._det_table.verticalHeader().setVisible(False)
        self._det_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._det_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._det_table.setMinimumHeight(160)
        det_hdr = self._det_table.horizontalHeader()
        for col in (0, 2, 3, 4):
            det_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        det_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self._det_table.itemDoubleClicked.connect(
            lambda _item: self.open_module_requested.emit("threat_detection")
        )
        det_panel.body_layout.addWidget(self._det_table)
        grid.addWidget(det_panel, 0, 0)

        # Right: Incident Severity Distribution + Processing Jobs
        jobs_panel = SectionPanel(
            "Severity Breakdown & Processing Jobs",
            badge_text="OPERATIONS",
            badge_variant="info",
        )
        self._sev_summary_lbl = QLabel(
            "Severity Distribution: Critical 0 · High 0 · Medium 0 · Low 0"
        )
        self._sev_summary_lbl.setObjectName("MonoText")
        self._sev_summary_lbl.setWordWrap(True)
        jobs_panel.body_layout.addWidget(self._sev_summary_lbl)

        self._jobs_table = QTableWidget(0, 5)
        self._jobs_table.setHorizontalHeaderLabels(
            ["Job Type", "Target", "Status", "Progress", "Started"]
        )
        self._jobs_table.verticalHeader().setVisible(False)
        self._jobs_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._jobs_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._jobs_table.setMinimumHeight(160)
        job_hdr = self._jobs_table.horizontalHeader()
        for col in (0, 2, 3, 4):
            job_hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.ResizeToContents)
        job_hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        jobs_panel.body_layout.addWidget(self._jobs_table)
        grid.addWidget(jobs_panel, 0, 1)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self._main_layout.addLayout(grid)

    def _on_metric_clicked(self, key: str) -> None:
        targets = {
            "system_health": "system_logs",
            "network_monitor": "network_monitor",
            "threat_detection": "threat_detection",
            "ai_agents": "ai_agents",
            "model_status": "model_laboratory",
        }
        route = targets.get(key)
        if route:
            self.open_module_requested.emit(route)

    def _build_activity_panel(self) -> None:
        activity_panel = SectionPanel(
            "Activity Timeline & Workstation Audit",
            badge_text="LIVE · SQLITE",
            badge_variant="live",
        )
        logs_btn = QPushButton("Open System Logs")
        logs_btn.setObjectName("SecondaryButton")
        logs_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        logs_btn.clicked.connect(lambda: self.open_module_requested.emit("system_logs"))
        activity_panel.add_header_widget(logs_btn)

        self._activity_table = QTableWidget(0, 5)
        self._activity_table.setHorizontalHeaderLabels(
            ["Timestamp", "Level", "Source", "Event", "Origin"]
        )
        self._activity_table.verticalHeader().setVisible(False)
        self._activity_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._activity_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._activity_table.setMinimumHeight(200)
        self._activity_table.itemDoubleClicked.connect(
            lambda _item: self.open_module_requested.emit("system_logs")
        )
        header = self._activity_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        activity_panel.body_layout.addWidget(self._activity_table)
        self._main_layout.addWidget(activity_panel)

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Populate real workstation posture, telemetry summaries, cases, and activity."""
        db_text = "SQLite WAL OK" if snapshot.database_connected else "SQLite Error"
        self._posture_badge.set_state(
            "WORKSTATION OPERATIONAL" if snapshot.database_connected else "STORAGE DEGRADED",
            "live" if snapshot.database_connected else "error",
        )
        self._runtime_summary.setText(
            f"Python {snapshot.python_version}  ·  {snapshot.os_summary}  ·  "
            f"{db_text}  ·  Log {snapshot.log_size_kb:.1f} KB"
        )

        for indicator in snapshot.subsystems:
            card = self._metric_cards.get(indicator.key)
            if card is not None:
                card.update_data(
                    indicator.value,
                    indicator.detail,
                    state=indicator.state,
                    is_demo=indicator.is_demo,
                )

        net = snapshot.network_summary
        self._net_kv.set_value("captures", f"{int(net.get('capture_count', 0)):,}")
        self._net_kv.set_value("flows", f"{int(net.get('total_flows', 0)):,}")
        self._net_kv.set_value("packets", f"{int(net.get('total_packets', 0)):,}")
        self._net_kv.set_value("bytes", _format_bytes(int(net.get("total_bytes", 0))))
        self._net_kv.set_value(
            "protocols",
            f"{int(net.get('tcp_flows', 0)):,} / {int(net.get('udp_flows', 0)):,} / "
            f"{int(net.get('other_flows', 0)):,}",
        )
        self._net_kv.set_value("datasets", f"{int(net.get('dataset_imports', 0)):,}")

        ml = snapshot.ml_summary
        threat = snapshot.threat_summary
        validated_n = int(ml.get("validated_models", 0))
        suspicious_n = int(threat.get("suspicious_predictions", 0))
        open_n = int(threat.get("open_incidents", 0))
        confirmed_n = int(threat.get("confirmed_incidents", 0))
        self._ml_kv.set_value(
            "validated",
            f"{validated_n} / {int(ml.get('total_models', 0))}",
            color=COLORS["accent_emerald"] if validated_n > 0 else COLORS["text_secondary"],
        )
        self._ml_kv.set_value(
            "active_model", self._elide(str(ml.get("active_model_label", "None")), 24)
        )
        self._ml_kv.set_value("best_f1", str(ml.get("best_test_f1", "N/A")))
        self._ml_kv.set_value("scored_flows", f"{int(threat.get('total_predictions', 0)):,}")
        self._ml_kv.set_value(
            "suspicious_flows",
            f"{suspicious_n:,}",
            color=COLORS["accent_amber"] if suspicious_n > 0 else COLORS["accent_emerald"],
        )
        self._ml_kv.set_value(
            "open_incidents",
            f"{open_n:,} open / {confirmed_n:,} conf.",
            color=COLORS["accent_amber"] if open_n > 0 else COLORS["text_primary"],
        )

        ag = snapshot.agent_summary
        self._agent_kv.set_value(
            "roster",
            f"{int(ag.get('registered_agents', 6))} Ready",
            color=COLORS["accent_emerald"],
        )
        self._agent_kv.set_value(
            "solo_runs",
            f"{int(ag.get('completed_runs', 0)):,} ok / {int(ag.get('failed_runs', 0)):,} fail",
        )
        self._agent_kv.set_value(
            "investigations",
            f"{int(ag.get('completed_investigations', 0)):,} / "
            f"{int(ag.get('total_investigations', 0)):,} done",
        )
        self._agent_kv.set_value(
            "latest_run", self._elide(str(ag.get("latest_run_label", "None")), 24)
        )
        self._agent_kv.set_value("llm_mode", "Deterministic / Ollama")
        self._agent_kv.set_value(
            "guardrail", "Advisory Only", color=COLORS["accent_cyan"]
        )

        # Populate Recent Investigations
        invs = snapshot.recent_investigations
        if not invs:
            self._inv_stack.setCurrentWidget(self._inv_empty)
        else:
            self._inv_stack.setCurrentWidget(self._inv_table)
            self._inv_table.setRowCount(len(invs))
            for row, item in enumerate(invs):
                self._inv_table.setItem(row, 0, QTableWidgetItem(item.investigation_uid))
                self._inv_table.setItem(row, 1, QTableWidgetItem(item.title))
                st_item = QTableWidgetItem(item.status.upper())
                st_item.setForeground(
                    QColor(
                        COLORS["accent_emerald"]
                        if item.status == "completed"
                        else COLORS["accent_amber"]
                    )
                )
                self._inv_table.setItem(row, 2, st_item)
                self._inv_table.setItem(row, 3, QTableWidgetItem(str(item.steps_executed)))
                self._inv_table.setItem(row, 4, QTableWidgetItem(item.created_at))

        # Populate Recent Incidents
        incs = snapshot.recent_incidents
        if not incs:
            self._inc_stack.setCurrentWidget(self._inc_empty)
        else:
            self._inc_stack.setCurrentWidget(self._inc_table)
            self._inc_table.setRowCount(len(incs))
            for row, item in enumerate(incs):
                self._inc_table.setItem(row, 0, QTableWidgetItem(item.incident_uid))
                self._inc_table.setItem(row, 1, QTableWidgetItem(item.title))
                sev_item = QTableWidgetItem(item.severity)
                sev_color = {
                    "Critical": COLORS["accent_red"],
                    "High": COLORS["accent_amber"],
                    "Medium": COLORS["accent_cyan"],
                }.get(item.severity, COLORS["text_secondary"])
                sev_item.setForeground(QColor(sev_color))
                self._inc_table.setItem(row, 2, sev_item)
                self._inc_table.setItem(row, 3, QTableWidgetItem(item.confirmation_state))
                self._inc_table.setItem(row, 4, QTableWidgetItem(item.status))

        # Populate Recent ML Detections & Threat Intel posture
        self._ti_posture_lbl.setText(
            f"Local Offline IOCs: {snapshot.local_ioc_count:,} · "
            f"Recent Flagged Flows: {suspicious_n:,} of {int(threat.get('total_predictions', 0)):,}"
        )
        dets = snapshot.recent_detections
        self._det_table.setRowCount(len(dets))
        for row, d in enumerate(dets):
            self._det_table.setItem(row, 0, QTableWidgetItem(str(d.get("flow_id", ""))))
            self._det_table.setItem(
                row, 1, QTableWidgetItem(f"{d.get('src_ip', '')} -> {d.get('dst_ip', '')}")
            )
            self._det_table.setItem(row, 2, QTableWidgetItem(str(d.get("protocol", ""))))
            cls_txt = str(d.get("predicted_class", ""))
            cls_item = QTableWidgetItem(cls_txt)
            cls_item.setForeground(
                QColor(
                    COLORS["accent_emerald"]
                    if cls_txt.upper() in ("BENIGN", "NORMAL")
                    else COLORS["accent_red"]
                )
            )
            self._det_table.setItem(row, 3, cls_item)
            self._det_table.setItem(row, 4, QTableWidgetItem(str(d.get("model_name", ""))))

        # Incident Severity Distribution & Processing Jobs
        sev_dist = snapshot.incident_severity_distribution
        self._sev_summary_lbl.setText(
            "Severity: "
            f"Critical {sev_dist.get('Critical', 0)} · "
            f"High {sev_dist.get('High', 0)} · "
            f"Medium {sev_dist.get('Medium', 0)} · "
            f"Low {sev_dist.get('Low', 0)} · "
            f"Info {sev_dist.get('Informational', 0)}"
        )
        jobs = snapshot.recent_jobs
        self._jobs_table.setRowCount(len(jobs))
        for row, j in enumerate(jobs):
            self._jobs_table.setItem(row, 0, QTableWidgetItem(str(j.get("job_type", ""))))
            self._jobs_table.setItem(row, 1, QTableWidgetItem(str(j.get("target_name", ""))))
            st_txt = str(j.get("status", "")).upper()
            st_item = QTableWidgetItem(st_txt)
            st_item.setForeground(
                QColor(
                    COLORS["accent_emerald"]
                    if st_txt == "COMPLETED"
                    else COLORS["accent_red"] if st_txt == "FAILED" else COLORS["accent_amber"]
                )
            )
            self._jobs_table.setItem(row, 2, st_item)
            self._jobs_table.setItem(row, 3, QTableWidgetItem(f"{j.get('progress_pct', 0)}%"))
            self._jobs_table.setItem(row, 4, QTableWidgetItem(str(j.get("started_at", ""))))

        # Activity timeline
        self._activity_table.setRowCount(len(snapshot.recent_activity))
        for row, entry in enumerate(snapshot.recent_activity):
            self._activity_table.setItem(row, 0, QTableWidgetItem(entry.timestamp))

            lvl_item = QTableWidgetItem(entry.level)
            if entry.level in ("ERROR", "CRITICAL"):
                lvl_item.setForeground(QColor(COLORS["accent_red"]))
            elif entry.level == "WARNING":
                lvl_item.setForeground(QColor(COLORS["accent_amber"]))
            else:
                lvl_item.setForeground(QColor(COLORS["accent_emerald"]))
            self._activity_table.setItem(row, 1, lvl_item)

            self._activity_table.setItem(row, 2, QTableWidgetItem(entry.source))
            self._activity_table.setItem(
                row, 3, QTableWidgetItem(f"{entry.title} — {entry.detail}")
            )
            origin_item = QTableWidgetItem("LOCAL" if not entry.is_demo else "DEMO")
            origin_item.setForeground(
                QColor(COLORS["accent_cyan"] if not entry.is_demo else COLORS["accent_amber"])
            )
            self._activity_table.setItem(row, 4, origin_item)

    @staticmethod
    def _elide(text: str, max_chars: int = 24) -> str:
        return text if len(text) <= max_chars else f"{text[: max_chars - 1]}…"
