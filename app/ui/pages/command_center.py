"""Command Center overview page for the AEGIS desktop workstation."""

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
from app.ui.themes.dark_theme import COLORS

_PIPELINE_READINESS: tuple[tuple[str, str, str, str], ...] = (
    ("Desktop Shell (PySide6)", "Phase 1", "ACTIVE", "Native Qt navigation, dark theme & layouts"),
    ("Local Persistence (SQLite)", "Phase 1", "ACTIVE", "Metadata & event store ready"),
    ("Rotating Logger", "Phase 1", "ACTIVE", "Redacted structured logs at logs/aegis.log"),
    ("Network Flow Pipeline (Scapy)", "Phase 2", "ACTIVE", "Streaming PCAP & bidirectional flows"),
    ("CSV Dataset Engine (Pandas)", "Phase 2", "ACTIVE", "CICIDS2017 / UNSW-NB15 inspection"),
    ("ML Threat Models (Scikit-learn)", "Phase 3", "ACTIVE", "Classifiers & Isolation Forest"),
    ("Autonomous Agents (LangGraph/Ollama)", "Phase 5", "PLANNED", "Multi-agent local LLM loop"),
)


class CommandCenterPage(BasePage):
    """Primary workstation overview balancing live local telemetry and future placeholders."""

    refresh_requested = Signal()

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
        self._main_layout.setSpacing(14)
        scroll.setWidget(container)

        self._build_status_strip()
        self._build_metric_row()
        self._build_middle_grid()
        self._build_lower_grid()
        self._main_layout.addStretch(1)

    def _build_status_strip(self) -> None:
        strip = QFrame()
        strip.setObjectName("StatusStrip")
        layout = QHBoxLayout(strip)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(10)

        layout.addWidget(StatusBadge("PHASE 3 ML DETECTION", "info"))

        self._runtime_summary = QLabel("Initializing workstation telemetry...")
        self._runtime_summary.setObjectName("MonoText")
        self._runtime_summary.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        layout.addWidget(self._runtime_summary, 1)

        live_hint = StatusBadge("LIVE · LOCAL", "live")
        demo_hint = StatusBadge("DEMO · PHASE 2+", "demo")
        layout.addWidget(live_hint)
        layout.addWidget(demo_hint)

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
        grid.setSpacing(10)

        defaults = (
            ("system_health", "System Health", "CHECKING...", "Initializing runtime checks", False),
            ("network_monitor", "Network Monitor", "NOT ACTIVE", "Phase 2–3 placeholder", True),
            ("threat_detection", "Threat Detection", "STANDBY", "Phase 3 placeholder", True),
            ("ai_agents", "Active AI Agents", "0 / 0 ONLINE", "Phase 5 placeholder", True),
            ("model_status", "ML Model Runtime", "UNLOADED", "Phase 3 placeholder", True),
        )
        for col, (key, label, value, detail, is_demo) in enumerate(defaults):
            card = MetricCard(label, value, detail, state="planned", is_demo=is_demo)
            self._metric_cards[key] = card
            grid.addWidget(card, 0, col)
            grid.setColumnStretch(col, 1)

        self._main_layout.addLayout(grid)

    def _build_middle_grid(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        # Recent Activity (real local SQLite events)
        activity_panel = SectionPanel(
            "Recent Activity & Foundation Events",
            badge_text="LIVE · SQLITE",
            badge_variant="live",
        )
        self._activity_table = QTableWidget(0, 5)
        self._activity_table.setHorizontalHeaderLabels(
            ["Timestamp", "Level", "Source", "Event", "Origin"]
        )
        self._activity_table.verticalHeader().setVisible(False)
        self._activity_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._activity_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self._activity_table.setAlternatingRowColors(False)
        self._activity_table.setMinimumHeight(210)
        header = self._activity_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        activity_panel.body_layout.addWidget(self._activity_table)
        grid.addWidget(activity_panel, 0, 0)

        # Investigation Queue (placeholder empty state)
        queue_panel = SectionPanel(
            "Investigation Queue",
            badge_text="PLACEHOLDER · PHASE 4",
            badge_variant="demo",
        )
        queue_empty = EmptyStateWidget(
            "Investigation Queue Inactive",
            (
                "No autonomous investigations are queued. In Phase 4+, LangGraph workflows "
                "and analyst-escalated alerts will appear here with case priority and evidence "
                "status."
            ),
            badge_text="EMPTY · PHASE 4+",
            badge_variant="planned",
        )
        queue_panel.body_layout.addWidget(queue_empty, 1)
        grid.addWidget(queue_panel, 0, 1)

        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        self._main_layout.addLayout(grid)

    def _build_lower_grid(self) -> None:
        grid = QGridLayout()
        grid.setSpacing(12)

        # Model & Pipeline Readiness
        readiness_panel = SectionPanel(
            "Foundation & Pipeline Readiness",
            badge_text="ARCHITECTURE",
            badge_variant="info",
        )
        readiness_table = QTableWidget(len(_PIPELINE_READINESS), 4)
        readiness_table.setHorizontalHeaderLabels(["Component", "Target", "Status", "Scope"])
        readiness_table.verticalHeader().setVisible(False)
        readiness_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        readiness_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        readiness_table.setMinimumHeight(232)

        for row, (component, target, status, scope) in enumerate(_PIPELINE_READINESS):
            readiness_table.setItem(row, 0, QTableWidgetItem(component))
            readiness_table.setItem(row, 1, QTableWidgetItem(target))
            status_item = QTableWidgetItem(status)
            color = COLORS["accent_emerald"] if status == "ACTIVE" else COLORS["text_muted"]
            status_item.setForeground(QColor(color))
            readiness_table.setItem(row, 2, status_item)
            readiness_table.setItem(row, 3, QTableWidgetItem(scope))

        r_header = readiness_table.horizontalHeader()
        r_header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        r_header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        r_header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        r_header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        readiness_panel.body_layout.addWidget(readiness_table)
        grid.addWidget(readiness_panel, 0, 0)

        # Recent Incident Summaries (placeholder empty state)
        incident_panel = SectionPanel(
            "Recent Incident Summaries",
            badge_text="PLACEHOLDER · PHASE 5",
            badge_variant="demo",
        )
        incident_empty = EmptyStateWidget(
            "No Security Incidents Recorded",
            (
                "AEGIS does not fabricate synthetic security alerts in Phase 1. Verified "
                "incident narratives and AI-generated executive reports will appear here once "
                "detection and reporting engines are active."
            ),
            badge_text="NO LIVE EVENTS",
            badge_variant="planned",
        )
        incident_panel.body_layout.addWidget(incident_empty, 1)
        grid.addWidget(incident_panel, 0, 1)

        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        self._main_layout.addLayout(grid)

    def refresh(self, snapshot: SystemStatusSnapshot) -> None:
        """Populate real diagnostics and placeholder indicators from SystemStatusSnapshot."""
        db_text = "SQLite OK" if snapshot.database_connected else "SQLite Error"
        self._runtime_summary.setText(
            f"Python {snapshot.python_version}  |  {snapshot.os_summary}  |  "
            f"{db_text}  |  Log: {snapshot.log_size_kb:.1f} KB"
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

        self._activity_table.setRowCount(len(snapshot.recent_activity))
        for row, entry in enumerate(snapshot.recent_activity):
            self._activity_table.setItem(row, 0, QTableWidgetItem(entry.timestamp))
            self._activity_table.setItem(row, 1, QTableWidgetItem(entry.level))
            self._activity_table.setItem(row, 2, QTableWidgetItem(entry.source))
            summary = f"{entry.title} — {entry.detail}"
            self._activity_table.setItem(row, 3, QTableWidgetItem(summary))
            origin_label = "PLACEHOLDER" if entry.is_demo else "LIVE"
            self._activity_table.setItem(row, 4, QTableWidgetItem(origin_label))
